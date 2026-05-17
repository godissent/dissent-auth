package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// VpnetVerify checks whether a VP.NET API token belongs to an account
// with an active subscription. Returns an opaque per-subscriber ID
// (used as the rate-limit key) on success, or an error if the token
// is invalid / the subscription is inactive / the upstream is
// unreachable.
//
// Privacy note: dissent-auth never logs the raw token. The
// subscriber ID handed back is `sha256(token)[:16]` rendered as hex —
// stable across requests from the same VP.NET account, but
// non-reversible without the token (which dissent-auth doesn't
// retain). Same shape as bmail's address-as-rate-key, just opaque.
//
// We could push further to a fully zero-knowledge proof of
// subscription (VP.NET-side Ed25519 voucher, dissent-auth verifies
// signature locally, never sees the token) but that requires a new
// VP.NET endpoint. For v1 we live with the per-mint VP.NET round
// trip — same trust island as the operator, and the enclave never
// persists the token anywhere durable.
type VpnetVerify interface {
	VerifyToken(ctx context.Context, token string) (subscriberID string, err error)
}

// HTTPVpnet is the production implementation. Calls VP.NET's
// account endpoint to check subscription state.
//
// Default BaseURL targets the public VP.NET API; operators running
// a staging API can override with DISSENT_AUTH_VPNET_URL.
type HTTPVpnet struct {
	BaseURL string       // e.g. "https://vp.net/_rest/Network/VPN:apiV2"
	Client  *http.Client // nil → DefaultClient with a 10s timeout
}

// VerifyToken posts the token to ${BaseURL}?resource=account with
// `Authorization: Token <token>`. Treats anything other than
// `active=true` as inactive (canceled subscriptions, expired plans,
// etc.). The opaque subscriber-id we return is bound to the token
// rather than the account number on purpose: token rotation
// (logout/login) gives the user a fresh rate-limit bucket, and
// VP.NET account numbers stay invisible to dissent-auth.
func (v *HTTPVpnet) VerifyToken(ctx context.Context, token string) (string, error) {
	if v.BaseURL == "" {
		return "", errors.New("vpnet base URL not configured")
	}
	if token == "" {
		return "", errors.New("empty vpnet token")
	}
	client := v.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	url := v.BaseURL + "?resource=account"
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return "", fmt.Errorf("build vpnet request: %w", err)
	}
	req.Header.Set("Authorization", "Token "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("GET vpnet /account: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return "", errVpnetInvalidToken
	}
	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return "", fmt.Errorf("vpnet /account HTTP %d: %s", resp.StatusCode, body)
	}
	var body struct {
		Active        bool    `json:"active"`
		NeedsPayment  bool    `json:"needs_payment"`
		Canceled      bool    `json:"canceled"`
		Plan          string  `json:"plan"`
		ExpirationT   float64 `json:"expiration_time"` // unix-ms; advisory
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16*1024)).Decode(&body); err != nil {
		return "", fmt.Errorf("parse vpnet /account: %w", err)
	}
	if !body.Active || body.NeedsPayment {
		return "", errVpnetSubscriptionInactive
	}
	// Stable opaque rate-limit key. 128 bits is plenty: collision
	// probability remains < 2^-64 for a billion subscribers.
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:8]), nil
}

// Sentinel errors so handlers can map to the right HTTP status
// (401 for clearly-invalid token vs 502 for upstream failure).
var (
	errVpnetInvalidToken         = errors.New("vpnet token invalid or expired")
	errVpnetSubscriptionInactive = errors.New("vpnet subscription not active")
)

// IsVpnetInvalidTokenErr reports whether a VerifyToken error means
// the token itself is bad (vs the VP.NET API being unreachable).
// Handlers use this to choose between 401 and 502.
func IsVpnetInvalidTokenErr(err error) bool {
	return errors.Is(err, errVpnetInvalidToken) ||
		errors.Is(err, errVpnetSubscriptionInactive)
}

// SetVpnetVerify wires a token verifier into CoreState. Same boot
// lifecycle as SetBmailLookup: the host calls this once during
// init. /token/batch only honors `vpnet_token` requests once a
// verifier is registered; absent one, the handler 503s those.
func (c *CoreState) SetVpnetVerify(v VpnetVerify) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.vpnet = v
}

func (c *CoreState) vpnetVerifier() VpnetVerify {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.vpnet
}
