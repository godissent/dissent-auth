//go:build linux

package auth

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log"
	"net/http"

	"github.com/edgelesssys/ego/enclave"
)

// handleAttestation returns a DCAP remote attestation quote that
// commits to BOTH of this enclave's public keys. Wire shape:
//
//	GET /attestation
//	→ { "quote_b64":      "<base64 DCAP quote bytes>",
//	    "report_data_b64":"<base64 64-byte report_data>",
//	    "key_id":         "<16-hex>" }
//
// report_data layout (64 bytes — SGX's full report_data slot):
//
//	bytes[ 0..32] = SHA-256(public_key_der)         // RSA issuer SPKI
//	bytes[32..64] = SHA-256(manifest_pubkey_bytes)  // Ed25519 32-byte raw
//
// Binding BOTH keys lets clients root the manifest signature in
// hardware too — not just the RSA issuer. That's what enables key
// rotation without forcing every client to ship a new binary: as
// long as MRSIGNER stays the same (i.e. we sign the enclave with
// the same release key), clients trust whatever pubkeys the live
// enclave attests to. The client side does:
//
//	1. base64-decode quote_b64.
//	2. Verify the quote signature against Intel's attestation
//	   collateral. This proves the quote was produced by a real
//	   Intel SGX2 enclave running on a TCB-current CPU.
//	3. Check the quote's MRSIGNER matches the value baked into
//	   the client binary. MRSIGNER is the durable trust root —
//	   it only changes when we deliberately rotate the release
//	   signing key, which is a client-binary release event.
//	4. Check report_data[ 0..32] == SHA-256(public_key_der from /pubkey).
//	5. Check report_data[32..64] == SHA-256(manifest_pubkey_bytes from /pubkey).
//	6. Cross-check the quote's MRENCLAVE against the value pinned
//	   in the signed regions manifest (defensive: catches an
//	   operator who forgot to push a pin update after rotating
//	   the enclave binary). The manifest is already trusted by
//	   step 5, so this is a consistency check, not a trust root.
//
// Steps 4 and 5 wire "attested enclave" to "the keys serving
// /pubkey, /token/batch, and signing /regions right now are the
// ones inside that enclave." Without them, an attacker who
// controls the network could serve a real attestation quote
// alongside their own malicious pubkeys.
//
// Outside an SGX enclave (plain `go build` / dev run) GetRemoteReport
// errors. We surface 503 — the binary is alive, just not attestable.
func (c *CoreState) handleAttestation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed\n", http.StatusMethodNotAllowed)
		return
	}
	der := c.PublicKeyDER()
	if der == nil {
		http.Error(w, "issuer key not initialized\n", http.StatusServiceUnavailable)
		return
	}
	manifestPubB64 := c.ManifestPubkeyB64()
	if manifestPubB64 == "" {
		http.Error(w, "manifest key not initialized\n", http.StatusServiceUnavailable)
		return
	}
	manifestPub, err := base64.StdEncoding.DecodeString(manifestPubB64)
	if err != nil {
		log.Printf("/attestation: bad manifest pubkey b64: %v", err)
		http.Error(w, "manifest pubkey decode\n", http.StatusInternalServerError)
		return
	}

	// 64-byte report_data: hash of each key in its own half-slot.
	// Halves are independently checkable so a future schema bump
	// can rebind one without invalidating clients still pinned on
	// the other.
	var reportData [64]byte
	derHash := sha256.Sum256(der)
	manHash := sha256.Sum256(manifestPub)
	copy(reportData[0:32], derHash[:])
	copy(reportData[32:64], manHash[:])

	quote, err := enclave.GetRemoteReport(reportData[:])
	if err != nil {
		// Most likely cause outside production: binary launched
		// with plain `go build` / `./dissent-auth`, not under
		// `ego run`. Tell the caller clearly so the GUI can show
		// "this auth instance is not running in an enclave —
		// trust at your own risk" rather than a generic 5xx.
		if errors.Is(err, ErrNotInEnclave) ||
			(err != nil && err.Error() == "OE_UNSUPPORTED") {
			log.Printf("/attestation: not running in enclave")
			http.Error(w, "not running in an SGX enclave\n", http.StatusServiceUnavailable)
			return
		}
		log.Printf("/attestation: GetRemoteReport: %v", err)
		http.Error(w, "attestation failed\n", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		QuoteB64      string `json:"quote_b64"`
		ReportDataB64 string `json:"report_data_b64"`
		KeyID         string `json:"key_id"`
	}{
		QuoteB64:      base64.StdEncoding.EncodeToString(quote),
		ReportDataB64: base64.StdEncoding.EncodeToString(reportData[:]),
		KeyID:         c.KeyIDHex(),
	})
}

// ErrNotInEnclave is what enclave.GetRemoteReport surfaces when the
// process is alive but not running under EGo. The exact error
// string varies between EGo releases (we've seen "OE_UNSUPPORTED"
// and "this enclave is not in EGo mode"); detection is done by
// errors.Is() against this sentinel plus a string fallback so a
// future EGo bump that renames the error still degrades cleanly
// to 503 instead of 500.
var ErrNotInEnclave = errors.New("not running in enclave")
