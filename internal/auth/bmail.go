package auth

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// BmailLookup resolves a bmail address (e.g. `elohim@fullxp.net`) to
// its Ed25519 signing public key. The auth server uses it to verify
// that a /token/batch request actually comes from the claimed
// account — the bmail server is the sole source of truth for
// "does this address exist and what's its signing key?".
//
// Returning an error means the address doesn't resolve (404 from
// bmail) OR the lookup itself failed (transport, parse, etc.). The
// handler treats both as a 502 — we can't tell the cases apart
// without leaking enumeration info to the caller, and bmail is
// itself enumeration-hardened (it returns a deterministic pubkey
// for unknown addresses), so the distinction doesn't matter.
type BmailLookup interface {
	FetchSigningPubkey(ctx context.Context, address string) (ed25519.PublicKey, error)
}

// HTTPBmail is the production implementation. Talks to a bmail
// instance over plain HTTP/JSON; the bmail server typically lives
// on the same trust island (local network or VPN). Matches
// src/bmail.rs::fetch_signing_pubkey wire format 1:1.
type HTTPBmail struct {
	BaseURL string        // e.g. "https://bmail.ag"
	Client  *http.Client  // nil → DefaultClient with a 10s timeout
}

// FetchSigningPubkey GETs ${BaseURL}/auth/keys?address=<urlencoded>
// and base64-decodes `public_key_signing` into a 32-byte Ed25519
// public key. Same contract as Rust's fetch_signing_pubkey.
func (b *HTTPBmail) FetchSigningPubkey(ctx context.Context, address string) (ed25519.PublicKey, error) {
	if b.BaseURL == "" {
		return nil, errors.New("bmail base URL not configured")
	}
	client := b.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	u := b.BaseURL + "/auth/keys?address=" + url.QueryEscape(address)
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET /auth/keys: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return nil, fmt.Errorf("bmail /auth/keys HTTP %d: %s", resp.StatusCode, body)
	}
	var body struct {
		PublicKeySigning string `json:"public_key_signing"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&body); err != nil {
		return nil, fmt.Errorf("parse /auth/keys body: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(body.PublicKeySigning)
	if err != nil {
		return nil, fmt.Errorf("decode public_key_signing: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public_key_signing wrong length: %d (want %d)", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// SetBmailLookup wires an address→pubkey resolver into CoreState.
// Same boot lifecycle as SetIssuer: the host calls this once during
// init. /token/batch returns 502 until a lookup is registered.
func (c *CoreState) SetBmailLookup(b BmailLookup) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bmail = b
}

func (c *CoreState) bmailLookup() BmailLookup {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.bmail
}
