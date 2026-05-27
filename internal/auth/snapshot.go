package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// CoreSnapshot is the JSON-able view of everything the auth server
// needs to persist between boots. Wire-format-compatible with
// `src/auth/core.rs::CoreSnapshot` — a Rust-side snapshot file
// reloads here cleanly + vice versa.
//
// The reload path is keyed off field names so additive fields
// (e.g. new admin-curated counters) won't break older snapshots,
// and the JSON tag for `manifest_sk_seed` matches Rust's
// `[u8; 32]` byte-array → base64 emission.
type CoreSnapshot struct {
	// PKCS#8 PEM for the issuer RSA private key. Same string
	// `secret_key_to_pem` emits in Rust.
	IssuerSKPEM string `json:"issuer_sk_pem"`
	// Base64-standard-encoded 32-byte Ed25519 seed for the
	// manifest signing key. JSON-numeric arrays of bytes are
	// what serde emits by default, but those bloat the wire by
	// ~4x; we override to base64 here AND the Rust side uses a
	// matching #[serde(with = "..base64..")] attribute on this
	// field. Lock that here too — see manifest.go for the
	// matching code path.
	ManifestSKSeedB64 string `json:"manifest_sk_seed"`
	AdminSecret       string `json:"admin_secret"`
	// Base64 per-deployment HMAC salt for identityKey. Optional:
	// its ABSENCE marks a legacy snapshot whose Revoked/Rate keys
	// are raw bmail addresses — FromSnapshot then migrates them to
	// HMAC keys under a freshly-generated salt. Present ⇒ Revoked/
	// Rate are already HMAC keys, loaded as-is.
	IdentitySalt string             `json:"identity_salt,omitempty"`
	Revoked      []string           `json:"revoked"`
	Rate         map[string]*Bucket `json:"rate"`
	Regions      map[string]*Region `json:"regions"`
	// AuthAttestation pin survives restarts. Without persistence,
	// every bounce of the binary would silently drop the manifest
	// back to version=1 (no pin), and clients depending on the v2
	// pin would refuse to connect mid-session. Optional so existing
	// snapshots without the field load cleanly.
	AuthAttestationPin *AuthAttestation `json:"auth_attestation,omitempty"`
}

// Snapshot serializes the current state into a CoreSnapshot. Used
// by the host before flushing to disk (or, in the enclave build,
// before EGo-sealing).
//
// Returns an error if the issuer or manifest keys haven't been
// installed yet — boot-order check.
func (c *CoreState) Snapshot() (*CoreSnapshot, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if c.issuer == nil {
		return nil, errors.New("snapshot: issuer key not initialized")
	}
	if c.manifestKey == nil {
		return nil, errors.New("snapshot: manifest key not initialized")
	}

	pem, err := c.issuer.PEM()
	if err != nil {
		return nil, fmt.Errorf("snapshot: issuer pem: %w", err)
	}

	snap := &CoreSnapshot{
		IssuerSKPEM:       pem,
		ManifestSKSeedB64: base64.StdEncoding.EncodeToString(c.manifestKey.Seed()),
		AdminSecret:       c.adminSecret,
		IdentitySalt:      base64.StdEncoding.EncodeToString(c.identitySalt),
		Revoked:           make([]string, 0, len(c.revoked)),
		Rate:              make(map[string]*Bucket, len(c.rate)),
		Regions:           make(map[string]*Region, len(c.regions)),
	}
	for addr := range c.revoked {
		snap.Revoked = append(snap.Revoked, addr)
	}
	for k, b := range c.rate {
		cp := *b
		snap.Rate[k] = &cp
	}
	for name, r := range c.regions {
		cp := *r
		snap.Regions[name] = &cp
	}
	if c.attestationPin != nil {
		cp := *c.attestationPin
		snap.AuthAttestationPin = &cp
	}
	return snap, nil
}

// FromSnapshot rebuilds a CoreState from a previously-saved
// snapshot. The host calls this on boot if a sealed/persisted
// snapshot exists; otherwise GenerateIssuerKey + GenerateManifestKey
// and call Snapshot() to write one out (first-boot path).
//
// Live (heartbeat-driven) servers are intentionally NOT persisted —
// they re-register within ~30s of an auth restart, so the post-boot
// gap is small and explicit. Persisting them would risk pinning
// a stale endpoint after the operator moved a VPN region.
func FromSnapshot(snap *CoreSnapshot) (*CoreState, error) {
	if snap == nil {
		return nil, errors.New("FromSnapshot: nil snapshot")
	}
	issuer, err := LoadIssuerPEM(snap.IssuerSKPEM)
	if err != nil {
		return nil, fmt.Errorf("FromSnapshot: issuer: %w", err)
	}
	seed, err := base64.StdEncoding.DecodeString(snap.ManifestSKSeedB64)
	if err != nil {
		return nil, fmt.Errorf("FromSnapshot: manifest seed b64: %w", err)
	}
	mk, err := LoadManifestKeyFromSeed(seed)
	if err != nil {
		return nil, fmt.Errorf("FromSnapshot: manifest key: %w", err)
	}

	c := NewCoreState(snap.AdminSecret)
	c.SetIssuer(issuer)
	c.SetManifestKey(mk)

	// A snapshot WITH an identity_salt already has HMAC-keyed
	// revoked/rate maps — adopt the salt and load the keys as-is.
	// A snapshot WITHOUT one is legacy (raw-address keys): keep the
	// fresh salt NewCoreState generated and re-key each entry through
	// identityKey so the raw addresses never re-enter the maps. The
	// next saveSnapshot persists the salt + hashed keys, so this
	// migration runs exactly once.
	legacy := snap.IdentitySalt == ""
	if !legacy {
		salt, err := base64.StdEncoding.DecodeString(snap.IdentitySalt)
		if err != nil {
			return nil, fmt.Errorf("FromSnapshot: identity_salt b64: %w", err)
		}
		c.identitySalt = salt
	}

	c.mu.Lock()
	for _, addr := range snap.Revoked {
		if legacy {
			c.revoked[c.identityKey(addr)] = struct{}{}
		} else {
			c.revoked[addr] = struct{}{}
		}
	}
	for k, b := range snap.Rate {
		cp := *b
		if legacy {
			c.rate[c.identityKey(k)] = &cp
		} else {
			c.rate[k] = &cp
		}
	}
	for name, r := range snap.Regions {
		cp := *r
		c.regions[name] = &cp
	}
	if snap.AuthAttestationPin != nil {
		cp := *snap.AuthAttestationPin
		c.attestationPin = &cp
	}
	c.mu.Unlock()

	return c, nil
}

// MarshalJSON / UnmarshalJSON for Bucket force the Since field to
// the same format the Rust side writes: unix seconds as a JSON
// number (not RFC 3339 text). Default Go encoding renders time.Time
// as RFC 3339; that's harder to read for the operator AND a
// different number of bytes, which would break wire identity.
func (b Bucket) MarshalJSON() ([]byte, error) {
	return []byte(fmt.Sprintf(`{"count":%d,"since_unix":%d}`, b.Count, b.Since.Unix())), nil
}

func (b *Bucket) UnmarshalJSON(data []byte) error {
	var raw struct {
		Count     uint64 `json:"count"`
		SinceUnix int64  `json:"since_unix"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	b.Count = raw.Count
	b.Since = time.Unix(raw.SinceUnix, 0).UTC()
	return nil
}
