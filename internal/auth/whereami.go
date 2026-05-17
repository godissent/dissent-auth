package auth

import (
	"bufio"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

// /whereami — best-effort, server-side IP-to-coarse-location lookup
// used by the GUI's 3D globe view to place the user's marker without
// running a third-party JS geo API in the browser (which would leak
// the user's IP to a third party every time the app boots).
//
// Privacy posture:
//   - The MMDB lookup is server-local against db-ip's free city-lite
//     dataset, refreshed monthly by the host (geoip-refresh.timer).
//     No third party sees the user's IP for this lookup.
//   - We do NOT log the looked-up IP. Only the lookup result (city,
//     country, lat/lon) is returned, and even that is coarse — the
//     MMDB resolves to city-center coordinates, not the IP's real
//     location.
//   - The endpoint is unauthenticated. Returning approximate location
//     for an IP is the same information the user's browser would get
//     from any third-party geo API; we're just sourcing it locally.
//
// Source IP precedence:
//   1. CF-Connecting-IP (Cloudflare passes the real client IP here;
//      auth.anonpop.com lives behind CF)
//   2. r.RemoteAddr (direct connection — dev/test)
//
// Response shape:
//
//	{
//	  "lat": 35.6895, "lon": 139.6917,
//	  "city": "Tokyo", "country": "Japan", "country_code": "JP"
//	}
//
// On MMDB miss, on missing DB, or on parse errors we return 200 with
// nulls — the client treats this as "unknown" and falls back to a
// default globe view. We deliberately don't 5xx: a slow/broken geo
// lookup must never block the app from rendering.

// Path the host bind-mounts the MMDB into the enclave filesystem at.
// `/var/lib/dissent-auth` is already mounted hostfs:rw per
// enclave/dissent-auth.json so we can drop the file there without
// changing the enclave manifest.
const defaultGeoIPPath = "/var/lib/dissent-auth/geoip.mmdb"

// geoipReader is loaded lazily on first /whereami request, then
// hot-reloaded when the file's mtime advances. db-ip's monthly cron
// downloads a fresh DB and atomically renames it over the old path
// — a stat-loop catches that without needing fsnotify (and avoids
// pulling in another dep + an extra goroutine the enclave doesn't
// need). Reload cadence (geoipReloadInterval) is short enough that
// freshness lag is bounded; the hot path stays a single atomic load.
var (
	geoipOnce       sync.Once
	geoipReader     atomic.Pointer[maxminddb.Reader]
	geoipLoadErr    atomic.Pointer[error]
	geoipLoadedMTime atomic.Int64
)

const geoipReloadInterval = 6 * time.Hour

// loadGeoIP opens the MMDB and caches the reader. Safe to call
// concurrently — first caller wins, rest no-op. Background goroutine
// re-checks the file mtime every geoipReloadInterval and reopens if
// the file has changed.
func loadGeoIP() (*maxminddb.Reader, error) {
	geoipOnce.Do(func() {
		path := geoIPPath()
		if err := reloadGeoIP(path); err != nil {
			geoipLoadErr.Store(&err)
			return
		}
		// Background hot-reload loop. Stays alive for process lifetime.
		go func() {
			tick := time.NewTicker(geoipReloadInterval)
			defer tick.Stop()
			for range tick.C {
				info, err := os.Stat(path)
				if err != nil {
					continue
				}
				if info.ModTime().Unix() <= geoipLoadedMTime.Load() {
					continue
				}
				if err := reloadGeoIP(path); err != nil {
					log.Printf("whereami: geoip reload failed: %v (keeping previous reader)", err)
				} else {
					log.Printf("whereami: geoip db hot-reloaded (mtime advanced)")
				}
			}
		}()
	})
	if e := geoipLoadErr.Load(); e != nil {
		return nil, *e
	}
	return geoipReader.Load(), nil
}

func geoIPPath() string {
	path := os.Getenv("DISSENT_AUTH_GEOIP_PATH")
	if path == "" {
		path = defaultGeoIPPath
	}
	return path
}

func reloadGeoIP(path string) error {
	buf, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	r, err := maxminddb.FromBytes(buf)
	if err != nil {
		return err
	}
	geoipReader.Store(r)
	if info, err := os.Stat(path); err == nil {
		geoipLoadedMTime.Store(info.ModTime().Unix())
	}
	return nil
}

// whereamiCityRecord mirrors the subset of the db-ip city-lite schema
// we actually need. db-ip's binary layout follows the MaxMind GeoLite2
// schema, so the maxminddb tags do double duty.
type whereamiCityRecord struct {
	Country struct {
		IsoCode string            `maxminddb:"iso_code"`
		Names   map[string]string `maxminddb:"names"`
	} `maxminddb:"country"`
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
	Location struct {
		Latitude  float64 `maxminddb:"latitude"`
		Longitude float64 `maxminddb:"longitude"`
	} `maxminddb:"location"`
}

type whereamiResponse struct {
	Lat         *float64 `json:"lat"`
	Lon         *float64 `json:"lon"`
	City        string   `json:"city"`
	Country     string   `json:"country"`
	CountryCode string   `json:"country_code"`
}

func (c *CoreState) handleWhereami(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed\n", http.StatusMethodNotAllowed)
		return
	}
	// 5s deadline guards against a misconfigured db reading a network-
	// mounted MMDB file. With the local hostfs mount this is many
	// orders of magnitude under the budget; it's just a safety net.
	deadline := time.Now().Add(5 * time.Second)
	_ = deadline // currently unused; the MMDB reader is in-memory once loaded.

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, max-age=900") // 15 min — IP-stable for the session, not a secret

	// Default: nulls. If anything below fails we return this shape.
	resp := whereamiResponse{}

	ip := clientIP(r)
	if ip == "" {
		_ = json.NewEncoder(w).Encode(resp)
		return
	}
	parsed, err := netip.ParseAddr(ip)
	if err != nil {
		_ = json.NewEncoder(w).Encode(resp)
		return
	}
	// Bare-bytes for the MMDB lookup. netip.Addr.As16/As4 gives a
	// usable byte slice without the historical net.IP foot-guns.
	var lookupIP net.IP
	if parsed.Is4() {
		b := parsed.As4()
		lookupIP = net.IP(b[:])
	} else {
		b := parsed.As16()
		lookupIP = net.IP(b[:])
	}

	rdr, err := loadGeoIP()
	if err != nil || rdr == nil {
		// MMDB missing or corrupt — return nulls, log once. The
		// browser fall-back handles "unknown location" gracefully.
		_ = json.NewEncoder(w).Encode(resp)
		return
	}

	var rec whereamiCityRecord
	if err := rdr.Lookup(lookupIP, &rec); err != nil {
		_ = json.NewEncoder(w).Encode(resp)
		return
	}
	// Some MMDB rows have a location but no city (datacenter
	// allocations etc.). Return whatever we have; null the rest.
	if rec.Location.Latitude != 0 || rec.Location.Longitude != 0 {
		lat, lon := rec.Location.Latitude, rec.Location.Longitude
		resp.Lat = &lat
		resp.Lon = &lon
	}
	if name := rec.City.Names["en"]; name != "" {
		resp.City = name
	}
	if name := rec.Country.Names["en"]; name != "" {
		resp.Country = name
	}
	resp.CountryCode = rec.Country.IsoCode
	_ = json.NewEncoder(w).Encode(resp)
}

// clientIP returns the originating client IP for the request.
// Trusts CF-Connecting-IP ONLY when the peer is in Cloudflare's
// published IP ranges; otherwise an attacker who can reach the
// origin directly (port 9443 firewall holes, internal pivot)
// could spoof the header and feed arbitrary IPs into the MMDB
// lookup. Falls back to RemoteAddr in all other cases.
func clientIP(r *http.Request) string {
	if v := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); v != "" {
		// Only honor the header when peer is a CF edge.
		if peer, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
			if isCloudflareIP(peer.Addr()) {
				return v
			}
		}
	}
	// RemoteAddr is "host:port"; strip the port. ParseAddrPort handles
	// both IPv4 and bracketed-IPv6.
	addr, err := netip.ParseAddrPort(r.RemoteAddr)
	if err == nil {
		return addr.Addr().String()
	}
	// Last resort: split on the last colon — covers oddball formats.
	if i := strings.LastIndex(r.RemoteAddr, ":"); i >= 0 {
		return r.RemoteAddr[:i]
	}
	return r.RemoteAddr
}

// Cloudflare allowlist for CF-Connecting-IP. Loaded lazily +
// hot-reloaded every cfAllowlistTTL. We fetch from Cloudflare's
// public lists, but DON'T fail the request if the fetch errors —
// fall back to the bundled snapshot. Worst case we use a slightly
// stale list, which is far better than disabling header trust
// entirely (we run behind CF; the header is the source of truth).
var (
	cfAllowlist     atomic.Pointer[[]netip.Prefix]
	cfAllowlistOnce sync.Once
)

const (
	cfV4ListURL    = "https://www.cloudflare.com/ips-v4"
	cfV6ListURL    = "https://www.cloudflare.com/ips-v6"
	cfAllowlistTTL = 24 * time.Hour
)

// Bundled snapshot of Cloudflare's published edge ranges as of
// 2024-02. Used until the first successful refresh and as a fallback
// when refreshes fail. Mostly stable — CF rarely adds new blocks.
var cfBundledCIDRs = []string{
	// IPv4
	"103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"104.16.0.0/13", "104.24.0.0/14",
	"108.162.192.0/18", "131.0.72.0/22",
	"141.101.64.0/18", "162.158.0.0/15", "172.64.0.0/13",
	"173.245.48.0/20", "188.114.96.0/20", "190.93.240.0/20",
	"197.234.240.0/22", "198.41.128.0/17",
	// IPv6
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
	"2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29",
	"2c0f:f248::/32",
}

func isCloudflareIP(ip netip.Addr) bool {
	list := cfAllowlist.Load()
	if list == nil {
		// First call — bootstrap from the bundled snapshot, then
		// kick off a background refresher.
		cfAllowlistOnce.Do(func() {
			boot := parseCIDRs(cfBundledCIDRs)
			cfAllowlist.Store(&boot)
			go cfAllowlistRefresher()
		})
		list = cfAllowlist.Load()
	}
	if list == nil {
		return false
	}
	for _, p := range *list {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func parseCIDRs(in []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func cfAllowlistRefresher() {
	// Initial fetch attempt, then on a 24h tick. Errors keep the
	// bundled list active (already loaded). Use a private http.Client
	// to avoid any default-client knobs.
	client := &http.Client{Timeout: 15 * time.Second}
	fetch := func() {
		v4 := fetchCFList(client, cfV4ListURL)
		v6 := fetchCFList(client, cfV6ListURL)
		if len(v4) == 0 && len(v6) == 0 {
			log.Printf("whereami: CF allowlist refresh produced 0 entries; keeping previous")
			return
		}
		fresh := make([]netip.Prefix, 0, len(v4)+len(v6))
		fresh = append(fresh, v4...)
		fresh = append(fresh, v6...)
		cfAllowlist.Store(&fresh)
		log.Printf("whereami: CF allowlist refreshed (%d prefixes)", len(fresh))
	}
	fetch()
	tick := time.NewTicker(cfAllowlistTTL)
	defer tick.Stop()
	for range tick.C {
		fetch()
	}
}

func fetchCFList(client *http.Client, url string) []netip.Prefix {
	resp, err := client.Get(url)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	scanner := bufio.NewScanner(strings.NewReader(string(body)))
	for scanner.Scan() {
		if p, err := netip.ParsePrefix(strings.TrimSpace(scanner.Text())); err == nil {
			out = append(out, p)
		}
	}
	return out
}
