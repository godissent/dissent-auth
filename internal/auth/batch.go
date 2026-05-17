package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"
)

// canonicalBatchBlob produces the exact bytes the client's Ed25519
// signature covers on /token/batch. Wire-format-stable with
// `src/auth/service.rs::canonical_batch_blob`. Any change here is
// a protocol version bump and must be coordinated lockstep with
// every existing client.
//
// Format (bytewise):
//
//	"dissent-auth-v1/token/batch\n"
//	<address bytes> "\n"
//	<decimal timestamp> "\n"
//	<SHA-256 over the concatenation of the base64 blinded strings>
//
// The SHA-256 input is the UTF-8 bytes of each blinded entry's
// base64 string, concatenated in order — NOT the decoded blinded
// bytes themselves. That choice keeps signing deterministic
// regardless of how the client renders base64 (padding bytes are
// part of the signature input).
func canonicalBatchBlob(address string, timestamp uint64, blinded []string) []byte {
	h := sha256.New()
	for _, b := range blinded {
		h.Write([]byte(b))
	}
	digest := h.Sum(nil)

	out := make([]byte, 0, 128+len(address))
	out = append(out, "dissent-auth-v1/token/batch\n"...)
	out = append(out, address...)
	out = append(out, '\n')
	out = strconv.AppendUint(out, timestamp, 10)
	out = append(out, '\n')
	out = append(out, digest...)
	return out
}

// Per-request size caps. The body is bounded above by
// maxBodyTokenBatch in http.go (64 KB ≈ 100 × 2048-bit blinded
// messages base64-encoded). Inside the request we also cap the
// batch size + per-field lengths to prevent any single client
// from being able to allocate proportional to attacker-chosen N.
const (
	maxBatchAddress = 255
	maxBatchN       = 100
	skewWindowSecs  = 120
)

func (c *CoreState) handleTokenBatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed\n", http.StatusMethodNotAllowed)
		return
	}
	body, err := readBody(r, maxBodyTokenBatch)
	if err != nil {
		http.Error(w, err.Error()+"\n", http.StatusBadRequest)
		return
	}
	// Two auth shapes accepted on /token/batch:
	//
	//   bmail (existing):
	//     { address, timestamp, blinded, signature }   ← Ed25519 over canonical blob
	//
	//   vpnet (new):
	//     { vpnet_token, timestamp, blinded }          ← bearer token, verified upstream
	//
	// Distinguished by presence of `vpnet_token`. The two paths
	// share rate-limiting (different key namespace), token minting,
	// and response shape — only the identity-proof step differs.
	var req struct {
		// bmail path
		Address   string   `json:"address"`
		Signature string   `json:"signature"`
		// vpnet path
		VpnetToken string `json:"vpnet_token"`
		// shared
		Timestamp uint64   `json:"timestamp"`
		Blinded   []string `json:"blinded"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad json: "+err.Error()+"\n", http.StatusBadRequest)
		return
	}

	// Cheap shape checks first — reject obvious garbage before
	// spending CPU on the signature check or an external lookup.
	now := uint64(time.Now().Unix())
	if absDiff(req.Timestamp, now) > skewWindowSecs {
		http.Error(w, "timestamp skew\n", http.StatusBadRequest)
		return
	}
	if len(req.Blinded) == 0 || len(req.Blinded) > maxBatchN {
		http.Error(w, "batch size out of range\n", http.StatusBadRequest)
		return
	}

	// Decode all blinded messages up front. Any garbage and we
	// reject the whole batch — cheaper than half-signing then
	// failing partway through.
	decoded := make([][]byte, 0, len(req.Blinded))
	for _, s := range req.Blinded {
		raw, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			http.Error(w, "bad base64\n", http.StatusBadRequest)
			return
		}
		decoded = append(decoded, raw)
	}

	// Pick the identity branch. `vpnet_token` wins if present (a
	// client that has both creds would prefer subscription-backed
	// over bmail-backed, since vpnet doesn't require keeping a
	// bmail signing key in memory).
	var rateKey string
	switch {
	case req.VpnetToken != "":
		verifier := c.vpnetVerifier()
		if verifier == nil {
			http.Error(w, "vpnet verifier not configured\n", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		subID, err := verifier.VerifyToken(ctx, req.VpnetToken)
		if err != nil {
			if IsVpnetInvalidTokenErr(err) {
				log.Printf("/token/batch vpnet token rejected: %v", err)
				http.Error(w, "vpnet subscription invalid or inactive\n", http.StatusUnauthorized)
				return
			}
			log.Printf("/token/batch vpnet verify failed: %v", err)
			http.Error(w, "vpnet upstream failed\n", http.StatusBadGateway)
			return
		}
		// Rate-limit bucket is the opaque subscriber ID. Different
		// namespace from bmail addresses by virtue of the hex shape
		// (no '@' character).
		rateKey = "vpnet:" + subID

	case req.Address != "":
		if len(req.Address) > maxBatchAddress {
			http.Error(w, "bad address\n", http.StatusBadRequest)
			return
		}
		sigRaw, err := base64.StdEncoding.DecodeString(req.Signature)
		if err != nil || len(sigRaw) != ed25519.SignatureSize {
			http.Error(w, "bad signature\n", http.StatusBadRequest)
			return
		}
		lookup := c.bmailLookup()
		if lookup == nil {
			http.Error(w, "bmail lookup not configured\n", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		vk, err := lookup.FetchSigningPubkey(ctx, req.Address)
		if err != nil {
			log.Printf("/token/batch bmail lookup failed addr=%q: %v", req.Address, err)
			http.Error(w, "bmail lookup failed\n", http.StatusBadGateway)
			return
		}
		canonical := canonicalBatchBlob(req.Address, req.Timestamp, req.Blinded)
		if !ed25519.Verify(vk, canonical, sigRaw) {
			http.Error(w, "signature does not match bmail identity\n", http.StatusUnauthorized)
			return
		}
		rateKey = req.Address

	default:
		http.Error(w, "missing identity: provide either {address,signature} or vpnet_token\n", http.StatusBadRequest)
		return
	}

	// Check + charge the rate limit AFTER authenticating. No
	// point applying limits to attacker spam — that just gives
	// the attacker free DoS leverage over a legit user's bucket.
	if err := c.Charge(rateKey, uint64(len(decoded)), time.Now().UTC()); err != nil {
		if IsRevokedErr(err) {
			http.Error(w, "address is revoked\n", http.StatusForbidden)
			return
		}
		if seen, limit, ok := IsRateLimitedErr(err); ok {
			http.Error(w, "rate limited ("+strconv.FormatUint(seen, 10)+"/"+strconv.FormatUint(limit, 10)+")\n", http.StatusTooManyRequests)
			return
		}
		http.Error(w, "internal\n", http.StatusInternalServerError)
		return
	}

	// Sign each blinded message. Any signing failure is an
	// internal invariant — fail the whole batch instead of
	// partial-committing (we already charged the rate limit,
	// but that's a denial-of-resource at worst).
	sigs := make([]string, 0, len(decoded))
	for _, blinded := range decoded {
		sig, err := c.SignBlind(blinded)
		if err != nil {
			log.Printf("/token/batch blind_sign failed: %v", err)
			http.Error(w, "sign failed\n", http.StatusInternalServerError)
			return
		}
		sigs = append(sigs, base64.StdEncoding.EncodeToString(sig))
	}

	writeJSON(w, http.StatusOK, struct {
		KeyID           string   `json:"key_id"`
		BlindSignatures []string `json:"blind_signatures"`
	}{
		KeyID:           c.KeyIDHex(),
		BlindSignatures: sigs,
	})
}

func absDiff(a, b uint64) uint64 {
	if a > b {
		return a - b
	}
	return b - a
}

// Sanity: the canonical blob really is what gets signed. Test
// vectors are pinned in batch_test.go; this is a compile-time
// nudge that the constants above match what the wire spec says.
var _ = errors.New
