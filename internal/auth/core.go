// Package auth holds dissent-auth's trust-boundary state.
//
// This is the Go port of src/auth/core.rs. Everything here is pure
// compute — no disk I/O, no network, no wall-clock reads. Time is
// passed in explicitly so an enclave build can supply an attested
// time source instead of trusting the host's syscall.
//
// What lives here:
//
//   - The issuer keys (RSA for blind token signing, Ed25519 for
//     manifest signing). Not in this file yet — see tokens.go and
//     manifest.go in follow-up commits.
//   - The admin bearer secret.
//   - The revocation set.
//   - The per-address rolling rate-limit buckets.
//   - The static (admin-curated) region registry.
//   - The live (heartbeat-driven) server registry, GC'd by age.
//
// The HTTP layer in cmd/dissent-auth lives in the host process; it
// calls into this package and only this package for any decision
// that depends on the issuer's secret state.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"
	"sync"
	"time"
)

// Rate limit window + ceiling for token mints, per address.
const (
	RateWindow       = 24 * time.Hour
	DefaultRateLimit = 200
	HeartbeatMaxAge  = 90 * time.Second
)

// CoreError is the small set of categorical failures the trust
// boundary surfaces. Wire format must match what the Rust
// thiserror::Error produces today so existing dissent clients can
// parse the response identically. Keep the .Error() strings stable.
type CoreError struct {
	kind string
	// rateLimit fields, set only when kind == "rate".
	seen, limit uint64
}

func (e *CoreError) Error() string {
	switch e.kind {
	case "revoked":
		return "address is revoked"
	case "rate":
		// Match the Rust formatter: "rate limit exceeded (N/M in window)".
		return rateLimitMsg(e.seen, e.limit)
	default:
		return "core error"
	}
}

// IsRevoked reports whether err is the "address is revoked" sentinel.
func IsRevokedErr(err error) bool {
	c, ok := err.(*CoreError)
	return ok && c.kind == "revoked"
}

// IsRateLimitedErr reports whether err is the "rate limited" sentinel
// and returns the (seen, limit) counters from it.
func IsRateLimitedErr(err error) (uint64, uint64, bool) {
	c, ok := err.(*CoreError)
	if !ok || c.kind != "rate" {
		return 0, 0, false
	}
	return c.seen, c.limit, true
}

// Region is one entry in the signed regions manifest. Wire-compatible
// with Rust's crate::auth::core::Region — same field names, same
// optional handling, same JSON output bytes.
type Region struct {
	Name           string `json:"name"`
	Endpoint       string `json:"endpoint"`
	NoisePubkeyB64 string `json:"noise_pubkey_b64"`
	AddedAt        uint64 `json:"added_at"`
	// V2 multi-server. Omitted from JSON when empty so the v1 schema
	// byte-identity holds — critical: dissent clients verify a
	// detached Ed25519 signature over these bytes, so a stray field
	// shift breaks every existing install.
	Servers []ServerEntry `json:"servers,omitempty"`
}

// ServerEntry is a single backend in a multi-server region. Matches
// src/regions/mod.rs::ServerEntry.
type ServerEntry struct {
	Endpoint       string `json:"endpoint"`
	NoisePubkeyB64 string `json:"noise_pubkey_b64"`
	// Inner TUN address the client should use when dialing THIS
	// server, e.g. "10.6.0.2/32". Empty/absent on v1 manifests; new
	// clients prefer this over the local [Interface] Address. See
	// src/config.rs::resolve_regions on the Rust side.
	ClientAddress string `json:"client_address,omitempty"`
	// Tunnel MTU matching the server's tunhost (default 1380). 0 =
	// not reported, client keeps its local default.
	MTU uint32 `json:"mtu,omitempty"`
}

// LiveServer holds one server's heartbeat state — RAM-only, GC'd by
// age. Servers re-heartbeat every ~30s; anything not seen in
// HeartbeatMaxAge (90s) drops out of the merged manifest.
type LiveServer struct {
	Region         string
	Endpoint       string
	NoisePubkeyB64 string
	LastSeen       time.Time
	// Load is the most-recent reported metrics for this server, or
	// nil if the reporting binary doesn't yet support it. Used at
	// manifest-render time to pick the lowest-loaded server per
	// region.
	Load *ServerLoad
	// ClientAddress + MTU come from the server's [Server] config
	// and let clients learn what to put on their TUN device without
	// hardcoding it. Empty/0 if the reporting binary doesn't ship
	// them yet (v1 manifest fallback).
	ClientAddress string
	MTU           uint32
}

// ServerLoad is the optional per-server load report shipped on every
// heartbeat tick. All values are honest current samples (not
// averages) so the auth's lowest-score picker reflects "right now."
type ServerLoad struct {
	// 1-min CPU loadavg divided by cpu_capacity_cores, so 0..1.
	// >1.0 means the box is oversubscribed.
	CpuNorm float32
	// Throughput in+out on the tun device over the last sample
	// window, divided by the server's advertised BwCapacity. 0..1.
	BwNorm float32
	// Active VPN clients on this server.
	NClients uint32
}

// Score returns the picking score — lower is better. We use
// max(cpu, bw) so whichever bottleneck is closer to saturation
// drives the decision instead of a guessed weighted sum. Clamped
// to 0..1 since over-1.0 just means "fully loaded."
func (l *ServerLoad) Score() float32 {
	if l == nil {
		// No data → score 1.0 (worst) so this server loses any
		// tiebreak against a data-reporting peer in the same region.
		return 1.0
	}
	s := l.CpuNorm
	if l.BwNorm > s {
		s = l.BwNorm
	}
	if s < 0 {
		s = 0
	}
	if s > 1 {
		s = 1
	}
	return s
}

// Bucket is one address's rolling rate-limit counter. count tokens
// charged since `since` — the window slides forward whenever the
// host calls Charge with a now-unix past `since + RateWindow`.
type Bucket struct {
	Count uint64    `json:"count"`
	Since time.Time `json:"since"`
}

// CoreState is the authoritative state every method in this package
// closes over. Mutations all go through internal sync.RWMutexes;
// there are no exported channels or background goroutines — every
// effect is driven by a host-supplied method call.
type CoreState struct {
	// Admin bearer secret. Constant-time compared in AdminOK.
	adminSecret string

	mu sync.RWMutex // protects every map below

	// Per-deployment HMAC salt for identityKey. Set once at boot
	// (fresh on first run, restored from the sealed snapshot on
	// reload) and never mutated after, so identityKey reads it
	// without taking mu. The rate + revoked maps are keyed by
	// HMAC(identitySalt, lowercased-address), NOT the raw bmail
	// email — so the sealed snapshot never contains a raw address.
	identitySalt []byte

	revoked     map[string]struct{}
	rate        map[string]*Bucket
	rateLimit   uint64
	regions     map[string]*Region     // admin-curated, persistent
	liveServers map[string]*LiveServer // heartbeat-driven, GC'd

	// Issuer keypair (RSA, blind-sign tokens). Set by the host
	// during boot after unsealing or first-run generation; before
	// SetIssuer runs, sign/pubkey paths return errors. Stored as
	// a pointer so SetIssuer can swap atomically under the lock.
	// See issuer.go.
	issuer *IssuerKey

	// Manifest signing key (Ed25519). Different primitive + role
	// from the issuer key: this one signs the regions manifest
	// JSON, the issuer signs token nonces. Same boot lifecycle as
	// issuer — SetManifestKey must run before any manifest sign
	// or /pubkey response. See manifest.go.
	manifestKey *ManifestKey

	// Bmail pubkey lookup. The /token/batch handler uses it to
	// verify the caller actually owns the bmail address they
	// claim. Pluggable so tests can inject a stub; production is
	// HTTPBmail talking to a bmail server over the trust island.
	// See bmail.go.
	bmail BmailLookup

	// VP.NET subscription verifier — the second identity provider
	// alongside bmail. /token/batch accepts either an Ed25519-signed
	// bmail request OR a `vpnet_token` request; this checks the
	// latter by calling VP.NET's /account endpoint and returning an
	// opaque per-subscriber rate-limit key. Nil when the host hasn't
	// wired vpnet (e.g. local dev). See vpnet.go.
	vpnet VpnetVerify

	// SGX attestation pin. When set, every fresh regions manifest
	// bumps to version=2 and embeds this pin in the signed JSON.
	// Clients use the pin to verify that /attestation returns a
	// quote whose MRENCLAVE matches the value we claim is running.
	// Updated via the admin API on every dissent-auth release that
	// changes the signed enclave binary. See manifest.go.
	attestationPin *AuthAttestation
}

// NewCoreState boots a fresh state with the supplied admin bearer.
// Issuer/manifest keys aren't generated here — see token.go and
// manifest.go for those. The intent is that init flow is:
//
//	state := auth.NewCoreState(adminSecret)
//	state.SetIssuerKeys(...)        // tokens.go (follow-up)
//	state.SetManifestKey(...)       // manifest.go (follow-up)
//
// so the EGo sealing path can fill keys from a sealed blob or, on
// first run, generate them and re-seal.
func NewCoreState(adminSecret string) *CoreState {
	// Fresh identity salt. On a snapshot reload, FromSnapshot
	// overrides this with the persisted salt (or, for a legacy
	// snapshot without one, keeps this fresh salt and migrates the
	// raw-address keys onto it). 32 bytes from crypto/rand; the
	// process cannot meaningfully continue if the CSPRNG fails.
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		panic("auth: crypto/rand failed generating identity salt: " + err.Error())
	}
	return &CoreState{
		adminSecret:  adminSecret,
		identitySalt: salt,
		revoked:      make(map[string]struct{}),
		rate:         make(map[string]*Bucket),
		rateLimit:    DefaultRateLimit,
		regions:      make(map[string]*Region),
		liveServers:  make(map[string]*LiveServer),
	}
}

// identityKey maps a caller identity (a bmail email address, or a
// VP.NET opaque subscriber key) to the key under which we store its
// rate-limit + revocation state. We HMAC under the per-deployment
// identitySalt so the sealed snapshot holds only opaque tags — even
// if the enclave seal key were ever compromised, the at-rest data
// reveals no raw emails. Lowercased first to preserve bmail
// canonicalization (same address → same key regardless of case).
func (c *CoreState) identityKey(address string) string {
	mac := hmac.New(sha256.New, c.identitySalt)
	mac.Write([]byte(strings.ToLower(address)))
	return hex.EncodeToString(mac.Sum(nil))
}

// AdminOK returns true if `bearer` matches the configured admin
// secret. Uses subtle.ConstantTimeCompare so a timing-side-channel
// attacker can't byte-by-byte the secret.
func (c *CoreState) AdminOK(bearer string) bool {
	want := []byte(c.adminSecret)
	got := []byte(bearer)
	// ConstantTimeCompare requires equal length to even consider the
	// match. We explicitly check length first because constant-time
	// comparison on different-length slices returns 0 regardless and
	// a determined attacker could probe the secret length via len —
	// so leak nothing.
	if len(want) != len(got) {
		// Still consume the same amount of CPU as the equal-length
		// branch so the length check itself isn't a timing oracle.
		// subtle.ConstantTimeCompare over a copied buffer keeps the
		// instruction count proportional to len(want).
		_ = subtle.ConstantTimeCompare(want, want)
		return false
	}
	return subtle.ConstantTimeCompare(want, got) == 1
}

// IsRevoked reports whether `address` has been admin-revoked. The
// comparison is case-insensitive — addresses are bmail-canonicalized
// to lowercase before insertion.
func (c *CoreState) IsRevoked(address string) bool {
	key := c.identityKey(address)
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, ok := c.revoked[key]
	return ok
}

// Revoke marks `address` revoked. Returns true if this was a state
// change (so the host knows to flush to the sealed blob), false if
// it was already revoked.
func (c *CoreState) Revoke(address string) bool {
	norm := c.identityKey(address)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.revoked[norm]; ok {
		return false
	}
	c.revoked[norm] = struct{}{}
	return true
}

// Charge consumes `n` tokens from `address`'s rolling rate bucket.
// now is the host-supplied wall time (UTC). Errors:
//
//   - (*CoreError) revoked   — address is on the revocation list
//   - (*CoreError) rate      — would exceed RateLimit in the window
//
// Otherwise the bucket's count is incremented and nil is returned.
// Buckets whose window has fully elapsed get garbage-collected in
// the same write lock so the map can't unboundedly grow over time.
func (c *CoreState) Charge(address string, n uint64, now time.Time) error {
	norm := c.identityKey(address)
	c.mu.RLock()
	_, revoked := c.revoked[norm]
	c.mu.RUnlock()
	if revoked {
		return &CoreError{kind: "revoked"}
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	// GC stale buckets before insertion so the rolling-window logic
	// is honest about its memory.
	for k, b := range c.rate {
		if now.Sub(b.Since) >= RateWindow {
			delete(c.rate, k)
		}
	}

	b, ok := c.rate[norm]
	if !ok {
		b = &Bucket{Count: 0, Since: now}
		c.rate[norm] = b
	}
	if b.Count+n > c.rateLimit {
		return &CoreError{kind: "rate", seen: b.Count, limit: c.rateLimit}
	}
	b.Count += n
	return nil
}

// UpsertRegion inserts or replaces a manually-curated region. Live
// (heartbeat-driven) regions are handled separately via
// RecordHeartbeat — this is for the admin-API path only.
func (c *CoreState) UpsertRegion(r Region) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := r
	c.regions[r.Name] = &cp
}

// RemoveRegion deletes a manually-curated region. Returns true if
// something was removed, false if no such region existed.
func (c *CoreState) RemoveRegion(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.regions[name]; !ok {
		return false
	}
	delete(c.regions, name)
	return true
}

// RegionsSnapshot returns the admin-curated regions, by-value
// (callers don't share pointers with internal state).
func (c *CoreState) RegionsSnapshot() []Region {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]Region, 0, len(c.regions))
	for _, r := range c.regions {
		out = append(out, *r)
	}
	return out
}

// RecordHeartbeat inserts/refreshes a live-server entry. Servers
// must re-heartbeat within HeartbeatMaxAge to stay in the merged
// manifest; otherwise LiveServersSnapshot GCs them. `load` is the
// optional load report — nil means "old binary, no metrics yet"
// and that server scores 1.0 (worst) in lowest-load picking.
func (c *CoreState) RecordHeartbeat(serverID, region, endpoint, noisePubkeyB64 string, now time.Time, load *ServerLoad, clientAddress string, mtu uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.liveServers[serverID] = &LiveServer{
		Region:         region,
		Endpoint:       endpoint,
		NoisePubkeyB64: noisePubkeyB64,
		LastSeen:       now,
		Load:           load,
		ClientAddress:  clientAddress,
		MTU:            mtu,
	}
}

// LiveServersSnapshot returns the alive heartbeating servers as of
// `now`, GC-ing stale entries in the same pass under the write lock.
// Matches src/auth/core.rs::live_servers_snapshot semantics.
func (c *CoreState) LiveServersSnapshot(now time.Time) map[string]LiveServer {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, srv := range c.liveServers {
		if now.Sub(srv.LastSeen) >= HeartbeatMaxAge {
			delete(c.liveServers, k)
		}
	}
	out := make(map[string]LiveServer, len(c.liveServers))
	for k, v := range c.liveServers {
		out[k] = *v
	}
	return out
}

// Format the rate-limit error string identically to the Rust impl —
// dissent clients parse this in a few places (mostly logs), so keep
// it stable across language ports. "rate limit exceeded (S/L in window)".
func rateLimitMsg(seen, limit uint64) string {
	// Hand-rolled to avoid importing fmt at the top — strings.Builder
	// + strconv is half the binary size in an enclave context where
	// every dep gets measured into MRENCLAVE.
	var b strings.Builder
	b.WriteString("rate limit exceeded (")
	writeUint(&b, seen)
	b.WriteByte('/')
	writeUint(&b, limit)
	b.WriteString(" in window)")
	return b.String()
}

func writeUint(b *strings.Builder, v uint64) {
	if v == 0 {
		b.WriteByte('0')
		return
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	b.Write(buf[i:])
}
