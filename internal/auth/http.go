package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"strings"
	"time"
)

// Max body sizes per endpoint. Bigger than the largest legitimate
// request to be safe with small batch growth; small enough that a
// rogue client can't DoS the enclave heap.
const (
	maxBodyAdmin     = 8192   // admin upsert/revoke
	maxBodyHeartbeat = 4096   // single heartbeat record
	maxBodyTokenBatch = 65536 // up to ~25 blinded RSA-2048 msgs
)

// RegisterRoutes wires CoreState into a stdlib http.ServeMux. The
// HTTP handlers are the only piece in this package that does I/O
// (in or out of the enclave) — every decision goes through a
// CoreState method, the same way Rust's service.rs routes
// everything through AuthState.
//
// Routes ported in this commit:
//
//	GET    /pubkey
//	GET    /regions
//	POST   /heartbeat                 (admin bearer)
//	POST   /admin/regions             (admin bearer)
//	DELETE /admin/regions/<name>      (admin bearer)
//	POST   /admin/revoke              (admin bearer)
//	GET    /healthz                   (unauth, liveness only)
//
// Pending (follow-up commits): /token/batch, /register/challenge,
// /register/complete, /attestation.
func (c *CoreState) RegisterRoutes(mux *http.ServeMux) {
	// Public read-only endpoints: wrap with permissive CORS so the
	// browser-side /verify page on godissent.com can fetch the live
	// quote + keys and compare against the bundled MRENCLAVE pin.
	// These return only public data (attestation quote, public keys,
	// signed regions manifest, coarse geoip) — wildcard origin is
	// fine. Browser fetches use credentials:"omit" so no cookies are
	// in scope anyway. POST/admin endpoints stay un-CORS'd.
	mux.HandleFunc("/pubkey",      publicCORS(c.handlePubkey))
	mux.HandleFunc("/regions",     publicCORS(c.handleRegions))
	mux.HandleFunc("/attestation", publicCORS(c.handleAttestation))
	mux.HandleFunc("/whereami",    publicCORS(c.handleWhereami))

	mux.HandleFunc("/heartbeat", c.handleHeartbeat)
	mux.HandleFunc("/token/batch", c.handleTokenBatch)
	mux.HandleFunc("/admin/revoke", c.handleAdminRevoke)
	// Two admin/regions shapes share the prefix — distinguish on
	// method + trailing-name shape inside the handler.
	mux.HandleFunc("/admin/regions", c.handleAdminRegions)
	mux.HandleFunc("/admin/regions/", c.handleAdminRegions)
	mux.HandleFunc("/admin/attestation_pin", c.handleAdminAttestationPin)
	mux.HandleFunc("/healthz", c.handleHealthz)
}

// publicCORS wraps a GET-only public handler with the minimal CORS
// headers needed for browser-side fetches from godissent.com (and
// from any third-party auditor who wants to write a verifier of
// their own). We don't echo a specific Origin or set
// Access-Control-Allow-Credentials, so a misconfigured page can't
// gain access to anything it couldn't already curl anonymously.
func publicCORS(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "accept, content-type")
		// CF caches by default — keep the live quote fresh for the
		// verify page (every load should re-attest).
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		h(w, r)
	}
}

// handleAdminAttestationPin sets (POST) or clears (DELETE) the
// MRENCLAVE pin embedded in the signed regions manifest.
//
//	POST /admin/attestation_pin
//	  { "mrenclave": "<64-hex>", "mrsigner": "<64-hex>", "min_tcb_svn": "<hex|*>" }
//	  → { "ok": true }
//
//	DELETE /admin/attestation_pin
//	  → { "ok": true }
//
// Bearer is the admin secret. Validation: mrenclave + mrsigner must
// be 64 hex chars (32 bytes); min_tcb_svn empty / "*" disables the
// TCB check on clients. We don't verify the pin is consistent with
// what /attestation actually returns — operators run this command
// AFTER they've built + deployed a new enclave AND captured its
// `ego uniqueid` measurement.
func (c *CoreState) handleAdminAttestationPin(w http.ResponseWriter, r *http.Request) {
	if !adminOK(c, r) {
		http.Error(w, "unauthorized\n", http.StatusUnauthorized)
		return
	}
	switch r.Method {
	case http.MethodDelete:
		c.SetAuthAttestationPin(nil)
		writeJSONRaw(w, http.StatusOK, []byte(`{"ok":true}`))
	case http.MethodPost:
		body, err := readBody(r, maxBodyAdmin)
		if err != nil {
			http.Error(w, err.Error()+"\n", http.StatusBadRequest)
			return
		}
		var req AuthAttestation
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "bad json: "+err.Error()+"\n", http.StatusBadRequest)
			return
		}
		if !isHex(req.MREnclave, 64) {
			http.Error(w, "mrenclave must be 64 hex chars\n", http.StatusBadRequest)
			return
		}
		if !isHex(req.MRSigner, 64) {
			http.Error(w, "mrsigner must be 64 hex chars\n", http.StatusBadRequest)
			return
		}
		c.SetAuthAttestationPin(&req)
		writeJSONRaw(w, http.StatusOK, []byte(`{"ok":true}`))
	default:
		http.Error(w, "method not allowed\n", http.StatusMethodNotAllowed)
	}
}

func isHex(s string, want int) bool {
	if len(s) != want {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func (c *CoreState) handlePubkey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed\n", http.StatusMethodNotAllowed)
		return
	}
	der := c.PublicKeyDER()
	if der == nil {
		http.Error(w, "issuer key not initialized\n", http.StatusServiceUnavailable)
		return
	}
	body := struct {
		Version        uint32 `json:"version"`
		KeyID          string `json:"key_id"`
		PublicKeyDER   string `json:"public_key_der"`
		ManifestPubkey string `json:"manifest_pubkey"`
	}{
		Version:        1,
		KeyID:          c.KeyIDHex(),
		PublicKeyDER:   base64.StdEncoding.EncodeToString(der),
		ManifestPubkey: c.ManifestPubkeyB64(),
	}
	writeJSON(w, http.StatusOK, body)
}

func (c *CoreState) handleRegions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed\n", http.StatusMethodNotAllowed)
		return
	}
	now := time.Now().UTC()
	canonical, sig, err := c.SignCurrentManifest(uint64(now.Unix()))
	if err != nil {
		log.Printf("/regions sign: %v", err)
		http.Error(w, "internal\n", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		ManifestB64  string `json:"manifest_b64"`
		SignatureB64 string `json:"signature_b64"`
	}{
		ManifestB64:  base64.StdEncoding.EncodeToString(canonical),
		SignatureB64: base64.StdEncoding.EncodeToString(sig),
	})
}

func (c *CoreState) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed\n", http.StatusMethodNotAllowed)
		return
	}
	if !adminOK(c, r) {
		http.Error(w, "unauthorized\n", http.StatusUnauthorized)
		return
	}
	body, err := readBody(r, maxBodyHeartbeat)
	if err != nil {
		http.Error(w, err.Error()+"\n", http.StatusBadRequest)
		return
	}
	var req struct {
		ServerID       string `json:"server_id"`
		Region         string `json:"region"`
		Endpoint       string `json:"endpoint"`
		NoisePubkeyB64 string `json:"noise_pubkey_b64"`
		// Optional load fields. Pointers so we can distinguish "old
		// binary didn't send" (nil → no metrics, scores 1.0) from
		// "new binary sent 0.0" (legit idle).
		CpuNorm  *float32 `json:"cpu_norm,omitempty"`
		BwNorm   *float32 `json:"bw_norm,omitempty"`
		NClients *uint32  `json:"n_clients,omitempty"`
		// Optional client-config fields. Empty/0 from old binaries
		// → client falls back to its local [Interface] Address.
		ClientAddress string `json:"client_address,omitempty"`
		MTU           uint32 `json:"mtu,omitempty"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad json: "+err.Error()+"\n", http.StatusBadRequest)
		return
	}
	if req.ServerID == "" || len(req.ServerID) > 64 ||
		req.Region == "" || len(req.Region) > 64 ||
		req.Endpoint == "" || len(req.Endpoint) > 255 {
		http.Error(w, "bad fields\n", http.StatusBadRequest)
		return
	}
	if !isB64Bytes(req.NoisePubkeyB64, 32) {
		http.Error(w, "noise_pubkey_b64 must decode to 32 bytes\n", http.StatusBadRequest)
		return
	}
	// Build the optional ServerLoad. All three fields must be
	// present + finite; one missing → treat as "no load data" so
	// we don't half-honor a partial report.
	var load *ServerLoad
	if req.CpuNorm != nil && req.BwNorm != nil && req.NClients != nil {
		cpu, bw := *req.CpuNorm, *req.BwNorm
		if !math.IsNaN(float64(cpu)) && !math.IsInf(float64(cpu), 0) &&
			!math.IsNaN(float64(bw)) && !math.IsInf(float64(bw), 0) {
			if cpu < 0 {
				cpu = 0
			}
			if bw < 0 {
				bw = 0
			}
			load = &ServerLoad{
				CpuNorm:  cpu,
				BwNorm:   bw,
				NClients: *req.NClients,
			}
		}
	}
	// Sanity-check the client_address before it flows into the signed
	// manifest. A heartbeat from a rogue (admin-bearer-compromised)
	// region could otherwise inject arbitrary CIDR into clients'
	// `[Interface] Address`, breaking their routing or worse pointing
	// the tunnel at an attacker-controlled subnet. Required shape:
	//   - parses as a valid CIDR
	//   - inside RFC1918 / CGNAT ranges (10/8, 172.16/12, 192.168/16,
	//     100.64/10) — tunnel inner IPs have no business being public
	clientAddr := validateClientAddress(req.ClientAddress)
	// MTU: keep within sane WireGuard/IPv4 path bounds. 576 is the
	// IPv4 minimum; 1500 is the standard Ethernet max. 0 = unset
	// (preserved as "use local default").
	mtu := req.MTU
	if mtu != 0 && (mtu < 576 || mtu > 1500) {
		log.Printf("heartbeat: rejecting out-of-range mtu=%d (must be 0 or 576..1500)", mtu)
		mtu = 0
	}
	c.RecordHeartbeat(req.ServerID, req.Region, req.Endpoint, req.NoisePubkeyB64, time.Now().UTC(), load, clientAddr, mtu)
	writeJSONRaw(w, http.StatusOK, []byte(`{"ok":true}`))
}

// validateClientAddress returns the input unchanged if it's a sane
// private-range CIDR, or "" if not. Empty propagates into the manifest
// as "absent" so clients fall back to their local [Interface] Address.
func validateClientAddress(s string) string {
	if s == "" || len(s) > 64 {
		return ""
	}
	ip, ipNet, err := net.ParseCIDR(s)
	if err != nil {
		// Bare IP fallback — still validate the range.
		ip = net.ParseIP(s)
		if ip == nil {
			return ""
		}
	}
	_ = ipNet
	if ip4 := ip.To4(); ip4 != nil {
		// 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10
		switch {
		case ip4[0] == 10:
			return s
		case ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31:
			return s
		case ip4[0] == 192 && ip4[1] == 168:
			return s
		case ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127:
			return s
		default:
			log.Printf("heartbeat: rejecting out-of-range client_address=%s (must be RFC1918 or CGNAT)", s)
			return ""
		}
	}
	// IPv6: only the ULA range fc00::/7.
	if ip[0]&0xfe == 0xfc {
		return s
	}
	log.Printf("heartbeat: rejecting non-ULA IPv6 client_address=%s", s)
	return ""
}

func (c *CoreState) handleAdminRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed\n", http.StatusMethodNotAllowed)
		return
	}
	if !adminOK(c, r) {
		http.Error(w, "unauthorized\n", http.StatusUnauthorized)
		return
	}
	body, err := readBody(r, maxBodyAdmin)
	if err != nil {
		http.Error(w, err.Error()+"\n", http.StatusBadRequest)
		return
	}
	var req struct {
		Address string `json:"address"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad json: "+err.Error()+"\n", http.StatusBadRequest)
		return
	}
	if req.Address == "" || len(req.Address) > 320 {
		http.Error(w, "bad address\n", http.StatusBadRequest)
		return
	}
	newly := c.Revoke(req.Address)
	writeJSON(w, http.StatusOK, struct {
		Revoked    bool `json:"revoked"`
		NewlyAdded bool `json:"newly"`
	}{Revoked: true, NewlyAdded: newly})
}

// handleAdminRegions dispatches by method + URL shape:
//
//	POST   /admin/regions          → upsert
//	DELETE /admin/regions/<name>   → remove
//
// The list endpoint isn't exposed (operators already see regions
// via /regions, which is public; an admin-only GET would just be
// duplication).
func (c *CoreState) handleAdminRegions(w http.ResponseWriter, r *http.Request) {
	if !adminOK(c, r) {
		http.Error(w, "unauthorized\n", http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/admin/regions":
		c.adminRegionsUpsert(w, r)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/admin/regions/"):
		name := strings.TrimPrefix(r.URL.Path, "/admin/regions/")
		c.adminRegionsDelete(w, name)
	default:
		http.Error(w, "method not allowed\n", http.StatusMethodNotAllowed)
	}
}

func (c *CoreState) adminRegionsUpsert(w http.ResponseWriter, r *http.Request) {
	body, err := readBody(r, maxBodyAdmin)
	if err != nil {
		http.Error(w, err.Error()+"\n", http.StatusBadRequest)
		return
	}
	type serverReq struct {
		Endpoint       string `json:"endpoint"`
		NoisePubkeyB64 string `json:"noise_pubkey_b64"`
	}
	var req struct {
		Name           string      `json:"name"`
		Endpoint       string      `json:"endpoint"`
		NoisePubkeyB64 string      `json:"noise_pubkey_b64"`
		Servers        []serverReq `json:"servers"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad json: "+err.Error()+"\n", http.StatusBadRequest)
		return
	}
	if req.Name == "" || len(req.Name) > 64 {
		http.Error(w, "bad name\n", http.StatusBadRequest)
		return
	}
	// Build server list: v2 (servers array) wins, else v1 fields.
	var servers []ServerEntry
	if len(req.Servers) > 0 {
		for _, s := range req.Servers {
			servers = append(servers, ServerEntry{Endpoint: s.Endpoint, NoisePubkeyB64: s.NoisePubkeyB64})
		}
	} else if req.Endpoint != "" && req.NoisePubkeyB64 != "" {
		servers = []ServerEntry{{Endpoint: req.Endpoint, NoisePubkeyB64: req.NoisePubkeyB64}}
	} else {
		http.Error(w, "need either {endpoint, noise_pubkey_b64} or {servers: [...]}\n", http.StatusBadRequest)
		return
	}
	if len(servers) == 0 || len(servers) > 16 {
		http.Error(w, "server count must be 1..16\n", http.StatusBadRequest)
		return
	}
	for _, s := range servers {
		if s.Endpoint == "" || len(s.Endpoint) > 255 || s.NoisePubkeyB64 == "" {
			http.Error(w, "bad server fields\n", http.StatusBadRequest)
			return
		}
		if !isB64Bytes(s.NoisePubkeyB64, 32) {
			http.Error(w, "noise_pubkey_b64 must decode to 32 bytes\n", http.StatusBadRequest)
			return
		}
	}
	// Single-server: emit only v1 fields (servers stays empty so
	// canonical bytes byte-match the old schema). Multi: mirror
	// servers[0] into v1 + populate the v2 array.
	now := uint64(time.Now().Unix())
	region := Region{
		Name:           req.Name,
		Endpoint:       servers[0].Endpoint,
		NoisePubkeyB64: servers[0].NoisePubkeyB64,
		AddedAt:        now,
	}
	if len(servers) > 1 {
		region.Servers = servers
	}
	c.UpsertRegion(region)
	writeJSONRaw(w, http.StatusOK, []byte(`{"ok":true}`))
}

func (c *CoreState) adminRegionsDelete(w http.ResponseWriter, name string) {
	if name == "" || len(name) > 64 {
		http.Error(w, "bad region name\n", http.StatusBadRequest)
		return
	}
	if c.RemoveRegion(name) {
		writeJSONRaw(w, http.StatusOK, []byte(`{"removed":true}`))
	} else {
		http.Error(w, "no such region\n", http.StatusNotFound)
	}
}

func (c *CoreState) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

// adminOK extracts the Bearer token from the Authorization header
// and constant-time compares against the admin secret in CoreState.
func adminOK(c *CoreState, r *http.Request) bool {
	tok, ok := extractBearer(r.Header.Get("Authorization"))
	if !ok {
		return false
	}
	return c.AdminOK(tok)
}

func extractBearer(h string) (string, bool) {
	const prefix = "Bearer "
	if !strings.HasPrefix(h, prefix) {
		return "", false
	}
	return strings.TrimSpace(h[len(prefix):]), true
}

// readBody caps the request body at `max` bytes. Returns an error
// with a stable user-facing message so handlers can pass it to
// http.Error directly.
func readBody(r *http.Request, max int) ([]byte, error) {
	if r.Body == nil {
		return nil, errors.New("empty body")
	}
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, int64(max)+1))
	if err != nil {
		return nil, errors.New("body read error")
	}
	if len(body) > max {
		return nil, errors.New("body too large")
	}
	return body, nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		log.Printf("writeJSON: %v", err)
	}
}

// writeJSONRaw skips the Encoder when we have a pre-serialized
// trivial body like `{"ok":true}`. Same content-type semantics.
func writeJSONRaw(w http.ResponseWriter, code int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

// isB64Bytes returns true if `s` decodes (via standard b64) to
// exactly n bytes. Used to validate fixed-size keys on the wire.
func isB64Bytes(s string, n int) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return false
	}
	return len(b) == n
}
