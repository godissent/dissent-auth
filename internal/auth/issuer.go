package auth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/blindsign/blindrsa"
)

// IssuerKey wraps the RSA private key that signs anonymous tokens.
//
// On the wire, signing is just `m^d mod n` on the client-supplied
// blinded message bytes — there's no PSS-encoding step server-side
// (the client did that pre-blind). The variant choice
// (RSABSSA-SHA384-PSS-Randomized, matching Cloudflare's PAT profile
// and what `src/token.rs` produces) is entirely client-side.
//
// For server-side safety we delegate the actual RSA operation to
// cloudflare/circl/blindsign/blindrsa, which uses crypto/rsa's
// CRT-based constant-time private key decrypt path. Rolling our
// own with math/big.Int.Exp would be variable-time and leak the
// secret factors via timing.
//
// Key size: 2048. Pinned across Rust + Go for wire compatibility.
const issuerKeyBits = 2048

type IssuerKey struct {
	sk *rsa.PrivateKey
	// Cached so KeyIDHex doesn't recompute SHA-256(DER) every call.
	pubDER     []byte
	keyIDHex16 string
}

// GenerateIssuerKey produces a fresh 2048-bit RSA keypair. Used once
// at first boot; subsequent boots reload via LoadIssuerPEM from
// sealed state. Tests use this too.
func GenerateIssuerKey() (*IssuerKey, error) {
	sk, err := rsa.GenerateKey(rand.Reader, issuerKeyBits)
	if err != nil {
		return nil, fmt.Errorf("rsa.GenerateKey: %w", err)
	}
	return newIssuerKey(sk)
}

// LoadIssuerPEM parses a PKCS#8 PEM-encoded RSA private key. Wire-
// compatible with what src/token.rs::secret_key_to_pem writes today
// (rsa::pkcs8::EncodePrivateKey::to_pkcs8_pem with PEM label
// "PRIVATE KEY"), so an in-place migration is just `mv` the existing
// /var/lib/dissent-auth/state.json's issuer_sk_pem field into a
// sealed blob the Go side reads.
func LoadIssuerPEM(pemStr string) (*IssuerKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("issuer PEM: no PEM block")
	}
	var sk *rsa.PrivateKey
	switch block.Type {
	case "PRIVATE KEY":
		// PKCS#8 — the format Rust's `to_pem` emits.
		any, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("PKCS#8 parse: %w", err)
		}
		var ok bool
		sk, ok = any.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("issuer PEM: not an RSA key")
		}
	case "RSA PRIVATE KEY":
		// PKCS#1 — what `openssl genrsa` writes by default.
		var err error
		sk, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("PKCS#1 parse: %w", err)
		}
	default:
		return nil, fmt.Errorf("issuer PEM: unexpected block type %q", block.Type)
	}
	return newIssuerKey(sk)
}

// PEM serializes the private key as PKCS#8 — byte-format-matching
// what Rust's `to_pem` writes today, so a Rust-generated key reloads
// here unchanged and vice versa.
func (k *IssuerKey) PEM() (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k.sk)
	if err != nil {
		return "", fmt.Errorf("MarshalPKCS8PrivateKey: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// PublicKeyDER returns the SubjectPublicKeyInfo encoding of the RSA
// public key — what /pubkey returns to clients + VPN regions, and
// what `public_key_to_der` produces on the Rust side.
func (k *IssuerKey) PublicKeyDER() []byte {
	// Cached; immutable for the life of the key.
	return k.pubDER
}

// KeyIDHex is the first 16 hex chars (8 bytes) of SHA-256 over the
// SPKI DER. Stable per keypair; changes on rotation. Matches Rust's
// `key_id` 1:1.
func (k *IssuerKey) KeyIDHex() string {
	return k.keyIDHex16
}

// BlindSign applies the issuer's private key to a client-supplied
// blinded message. The variant pinned on the wire is RSABSSA-SHA384-
// PSS-Randomized (RFC 9474 suite 3 in the IETF profile, matching
// Cloudflare PAT and `src/token.rs`). Server is variant-blind —
// the same private operation works for any RSABSSA suite because
// the client did all the encoding pre-blind.
func (k *IssuerKey) BlindSign(blindedMsg []byte) ([]byte, error) {
	signer := blindrsa.NewSigner(k.sk)
	sig, err := signer.BlindSign(blindedMsg)
	if err != nil {
		return nil, fmt.Errorf("BlindSign: %w", err)
	}
	return sig, nil
}

// SetIssuer plugs an issuer keypair into the state. Host calls this
// during boot after unsealing (or after first-run generation +
// re-sealing). Goroutine-safe — replaces atomically under the
// CoreState lock.
func (c *CoreState) SetIssuer(k *IssuerKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.issuer = k
}

// PublicKeyDER returns the cached SPKI of the issuer key. Returns
// nil if no issuer has been set yet (boot ordering bug — should
// never happen after the host's init runs).
func (c *CoreState) PublicKeyDER() []byte {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.issuer == nil {
		return nil
	}
	return c.issuer.PublicKeyDER()
}

// KeyIDHex returns the cached 16-hex-char key ID, or "" if unset.
func (c *CoreState) KeyIDHex() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.issuer == nil {
		return ""
	}
	return c.issuer.KeyIDHex()
}

// SignBlind delegates to the issuer key. Errors if the issuer
// hasn't been set yet (boot order bug).
func (c *CoreState) SignBlind(blindedMsg []byte) ([]byte, error) {
	c.mu.RLock()
	issuer := c.issuer
	c.mu.RUnlock()
	if issuer == nil {
		return nil, errors.New("issuer key not initialized")
	}
	return issuer.BlindSign(blindedMsg)
}

func newIssuerKey(sk *rsa.PrivateKey) (*IssuerKey, error) {
	der, err := x509.MarshalPKIXPublicKey(&sk.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("MarshalPKIXPublicKey: %w", err)
	}
	h := sha256.Sum256(der)
	return &IssuerKey{
		sk:         sk,
		pubDER:     der,
		keyIDHex16: hex.EncodeToString(h[:8]),
	}, nil
}

// Compile-time check that crypto.Signer is implemented (used by the
// blindrsa.Signer factory above; if we ever swap in a hardware-token
// signer this is the interface to match).
var _ crypto.Signer = (*rsa.PrivateKey)(nil)
