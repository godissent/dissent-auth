package auth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"time"
)

// ManifestKey is the Ed25519 keypair that signs the regions
// manifest. Lives next to the issuer key in CoreState but is a
// different cryptographic primitive (Ed25519, not RSA) doing a
// different job (signing the regions list, not minting tokens).
//
// Wire-compatible with the Rust ed25519_dalek::SigningKey: the
// seed is 32 bytes, the public key is 32 bytes, signatures are
// 64 bytes — all deterministic per RFC 8032 so a Rust client
// pinning a manifest_pubkey verifies a Go-signed manifest
// without any code change.
type ManifestKey struct {
	priv ed25519.PrivateKey // 64 bytes: seed || pub
	pub  ed25519.PublicKey  // 32 bytes
}

// GenerateManifestKey creates a fresh Ed25519 keypair from
// crypto/rand. Used on first boot; subsequent boots reload via
// LoadManifestKeyFromSeed against the sealed snapshot's 32-byte
// seed.
func GenerateManifestKey() (*ManifestKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("ed25519.GenerateKey: %w", err)
	}
	return &ManifestKey{priv: priv, pub: pub}, nil
}

// LoadManifestKeyFromSeed reconstructs the keypair from the 32-byte
// seed. Matches what Rust's `SigningKey::from_bytes(&seed)` does
// — RFC 8032 says private key = seed; the public half is derived
// deterministically from the seed.
func LoadManifestKeyFromSeed(seed []byte) (*ManifestKey, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("manifest seed: want %d bytes, got %d", ed25519.SeedSize, len(seed))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return &ManifestKey{
		priv: priv,
		pub:  priv.Public().(ed25519.PublicKey),
	}, nil
}

// Seed returns the 32-byte seed — the only thing we need to
// persist in the sealed snapshot to reconstitute the keypair.
func (k *ManifestKey) Seed() []byte {
	return k.priv.Seed()
}

// PublicKeyB64 is the base64-encoded public key. Returned by the
// /pubkey endpoint as `manifest_pubkey`; clients pin this on first
// fetch and refuse later manifests that don't verify against it.
func (k *ManifestKey) PublicKeyB64() string {
	return base64.StdEncoding.EncodeToString(k.pub)
}

// SetManifestKey installs the manifest keypair into CoreState.
// Host calls this during boot after unsealing (or generating + re-
// sealing) the snapshot. Before SetManifestKey runs, the manifest
// signing methods return an error.
func (c *CoreState) SetManifestKey(k *ManifestKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.manifestKey = k
}

// SetAuthAttestationPin installs the SGX measurement clients should
// expect when they verify /attestation. Setting it bumps subsequent
// regions-manifest renders to version=2 and embeds the pin. Setting
// to nil reverts to version=1 (no pin advertised — useful for the
// initial deploy window before the first known-good MRENCLAVE is
// captured).
//
// Validation is light here because the admin API does the heavy lift
// (hex-only, 32-byte fields). Storing a struct value rather than a
// pointer-copy on read so concurrent /regions requests see a
// consistent pin or no pin, never half-set.
func (c *CoreState) SetAuthAttestationPin(p *AuthAttestation) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p == nil {
		c.attestationPin = nil
		return
	}
	cp := *p
	c.attestationPin = &cp
}

// AuthAttestationPin returns the current pin, or nil if unset.
func (c *CoreState) AuthAttestationPin() *AuthAttestation {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.attestationPin == nil {
		return nil
	}
	cp := *c.attestationPin
	return &cp
}

// ManifestPubkeyB64 — cached convenience for the /pubkey response.
// Empty string if the host forgot to call SetManifestKey.
func (c *CoreState) ManifestPubkeyB64() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.manifestKey == nil {
		return ""
	}
	return c.manifestKey.PublicKeyB64()
}

// canonicalManifest is the exact struct serde_json on the Rust side
// emits — same field declaration order, same field names, same
// types. Go's encoding/json preserves declaration order for struct
// fields, which matches Rust's serde_json default, so the
// resulting bytes are identical byte-for-byte. Critical: clients
// verify a detached Ed25519 signature over these bytes.
//
// Version 2 adds `auth_attestation`: the MRENCLAVE / MRSIGNER /
// min-TCB-SVN that clients should expect from /attestation. With
// the pin in the same signed document that lists regions, a
// rotation of the enclave binary is one atomic update — clients
// reject any /attestation quote whose measurement doesn't match
// what the manifest says it should be. omitempty so the wire
// stays byte-identical with v1 when the operator hasn't set a
// pin yet (older clients silently ignore the unknown field).
type canonicalManifest struct {
	Version         uint32           `json:"version"`
	Timestamp       uint64           `json:"timestamp"`
	Regions         []Region         `json:"regions"`
	AuthAttestation *AuthAttestation `json:"auth_attestation,omitempty"`
}

// AuthAttestation pins the SGX measurements clients should see when
// they verify the DCAP quote returned by /attestation. Fields:
//
//   - mrenclave    : hex SHA-256 of the enclave's measured pages.
//     Changes on every binary rebuild — that's the whole point. We
//     update this field via the admin API as part of any
//     dissent-auth release that changes code or build flags.
//   - mrsigner     : hex SHA-256 of the public key that signed the
//     enclave .so. Stable across binary rebuilds as long as
//     enclave/private.pem doesn't rotate.
//   - min_tcb_svn  : hex of the minimum acceptable CPU SVN. Clients
//     refuse quotes from CPUs running outdated microcode below this
//     threshold. "" disables the check (only acceptable in dev).
type AuthAttestation struct {
	MREnclave string `json:"mrenclave"`
	MRSigner  string `json:"mrsigner"`
	MinTCBSVN string `json:"min_tcb_svn"`
}

// regionsManifestCanonical returns the bytes the manifest key
// signs. Mirrors `src/auth/core.rs::regions_manifest_canonical`
// in semantics AND output bytes — same field order, no
// whitespace, HTML escaping disabled (Rust's serde_json doesn't
// HTML-escape either; Go's default does, so we override).
//
// Bumps to version=2 when an AuthAttestation pin is set, stays at
// version=1 otherwise. The wire field is omitempty so a "no pin
// yet" deployment continues to produce v1-byte-identical bytes,
// which keeps the migration path open: only clients that opt into
// v2 (and know how to verify an attestation pin) need to handle
// the new field.
func (c *CoreState) regionsManifestCanonical(timestamp uint64) ([]byte, error) {
	regions := c.mergedRegions(time.Unix(int64(timestamp), 0).UTC())

	c.mu.RLock()
	pin := c.attestationPin
	c.mu.RUnlock()

	version := uint32(1)
	if pin != nil {
		version = 2
	}
	// Operator opt-in to v3 emission. v3 is byte-identical to v2 in
	// JSON shape; only the signed input changes (prepended domain
	// tag). Clients that don't understand v3 reject the version and
	// fall back to their cached manifest, so the rollout is graceful.
	if os.Getenv("DISSENT_MANIFEST_V3") == "1" {
		version = 3
	}
	manifest := canonicalManifest{
		Version:         version,
		Timestamp:       timestamp,
		Regions:         regions,
		AuthAttestation: pin,
	}

	// json.Marshal HTML-escapes by default (<,>,& → <…). Rust
	// doesn't, and clients verify bytes — so use Encoder with
	// SetEscapeHTML(false). json.Encoder writes a trailing newline
	// after each Encode; strip it.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(manifest); err != nil {
		return nil, fmt.Errorf("canonicalize manifest: %w", err)
	}
	out := bytes.TrimRight(buf.Bytes(), "\n")
	return out, nil
}

// ManifestSigningDomain is prepended to the canonical manifest bytes
// before Ed25519 signing when emitting v3 manifests. Without a
// domain separator the same key signing a different JSON shape (e.g.
// a future endpoint that takes the same signing key) could produce a
// signature that verifies on both intended and unintended inputs.
// The tag is also bound to v3 specifically so old clients that
// verify raw bytes (v1/v2) keep working.
const ManifestSigningDomain = "dissent-regions-manifest-v3\n"

// SignCurrentManifest produces (canonical_bytes, signature) for
// the current state at `timestamp` (host-supplied unix seconds, no
// enclave wall-clock trust). Errors if no manifest key has been
// installed yet — boot-order check, never expected post-init.
//
// v3 rollout: when DISSENT_MANIFEST_V3=1 is set, emits v3 with
// domain-separated signing input. Default stays at v1/v2 so we don't
// break older clients in the field. Flip the flag once the client
// fleet has rolled to a build that accepts v3.
func (c *CoreState) SignCurrentManifest(timestamp uint64) (canonical []byte, sig []byte, err error) {
	canonical, err = c.regionsManifestCanonical(timestamp)
	if err != nil {
		return nil, nil, err
	}
	c.mu.RLock()
	k := c.manifestKey
	c.mu.RUnlock()
	if k == nil {
		return nil, nil, errors.New("manifest key not initialized")
	}
	// Domain-separated sign over (tag || canonical) for v3 manifests.
	if isV3Manifest(canonical) {
		toSign := make([]byte, 0, len(ManifestSigningDomain)+len(canonical))
		toSign = append(toSign, []byte(ManifestSigningDomain)...)
		toSign = append(toSign, canonical...)
		sig = ed25519.Sign(k.priv, toSign)
	} else {
		sig = ed25519.Sign(k.priv, canonical)
	}
	return canonical, sig, nil
}

// isV3Manifest peeks at the version field without a full JSON parse
// — the canonical layout is stable: version is always the first
// field per the canonicalManifest struct order.
func isV3Manifest(canonical []byte) bool {
	const prefix = `{"version":3`
	return bytes.HasPrefix(canonical, []byte(prefix))
}

// mergedRegions mirrors `src/auth/core.rs::merged_regions`. Two
// sources combine into one alphabetized list:
//
//	1. The admin-curated static regions registry.
//	2. The heartbeat-driven live server registry, GC'd by age.
//
// For static regions that ALSO have live heartbeats, the v1 fields
// (endpoint, noise_pubkey_b64) stay untouched — pre-v2 clients
// keep dialing the original known-working entry — and only the
// v2 `servers` array gains the dedup-by-endpoint sorted union.
// For regions that ONLY exist via heartbeat, a synthesized
// Region entry is appended.
//
// Final list sorted by name. Per-region server lists sorted by
// endpoint. Determinism is mandatory because the canonical bytes
// get Ed25519-signed.
func (c *CoreState) mergedRegions(now time.Time) []Region {
	regions := c.RegionsSnapshot()
	// Static regions snapshot is unordered (Go map). Sort by name
	// to match the Rust BTreeMap iteration order.
	sort.Slice(regions, func(i, j int) bool { return regions[i].Name < regions[j].Name })

	// Group live servers by region. We keep each candidate's
	// reported load so the lowest-loaded one wins below.
	type liveCandidate struct {
		entry ServerEntry
		load  *ServerLoad
	}
	live := c.LiveServersSnapshot(now)
	liveByRegion := make(map[string][]liveCandidate, len(live))
	for _, srv := range live {
		liveByRegion[srv.Region] = append(liveByRegion[srv.Region], liveCandidate{
			entry: ServerEntry{
				Endpoint:       srv.Endpoint,
				NoisePubkeyB64: srv.NoisePubkeyB64,
				ClientAddress:  srv.ClientAddress,
				MTU:            srv.MTU,
			},
			load: srv.Load,
		})
	}

	// pickBest: per region, sort by (score asc, endpoint asc) and
	// take the first. nil-load scores 1.0 so missing-data servers
	// lose to any data-reporting peer; ties break on endpoint so
	// the canonical bytes stay deterministic across renders.
	pickBest := func(cands []liveCandidate) (liveCandidate, bool) {
		if len(cands) == 0 {
			return liveCandidate{}, false
		}
		sort.SliceStable(cands, func(i, j int) bool {
			si, sj := cands[i].load.Score(), cands[j].load.Score()
			if si != sj {
				return si < sj
			}
			return cands[i].entry.Endpoint < cands[j].entry.Endpoint
		})
		return cands[0], true
	}

	// Merge live into manual regions. v1 fields (Endpoint /
	// NoisePubkeyB64) are left UNCHANGED so pre-v2 clients still
	// hit a known-good static endpoint; for v2+ clients we replace
	// Servers with a single-entry list containing auth's pick.
	for i := range regions {
		r := &regions[i]
		cands, ok := liveByRegion[r.Name]
		if !ok || len(cands) == 0 {
			continue
		}
		delete(liveByRegion, r.Name)
		if best, found := pickBest(cands); found {
			r.Servers = []ServerEntry{best.entry}
		}
	}

	// Append regions that exist ONLY via heartbeat (no manual
	// entry). Single-entry Servers — auth pre-picked.
	nowUnix := uint64(now.Unix())
	for name, cands := range liveByRegion {
		best, found := pickBest(cands)
		if !found {
			continue
		}
		regions = append(regions, Region{
			Name:           name,
			Endpoint:       best.entry.Endpoint,
			NoisePubkeyB64: best.entry.NoisePubkeyB64,
			AddedAt:        nowUnix,
			Servers:        []ServerEntry{best.entry},
		})
	}

	sort.Slice(regions, func(i, j int) bool { return regions[i].Name < regions[j].Name })
	return regions
}
