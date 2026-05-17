//go:build ego

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"

	"github.com/edgelesssys/ego/enclave"
)

// EGo doesn't ship a high-level Seal/Unseal; it gives us a 16-byte
// seal key derived from MRSIGNER+productID (via GetProductSealKey),
// and we layer AES-256-GCM on top. The key is deterministic — same
// enclave + same CPU = same key — so a future binary signed with the
// same release key can decrypt previous on-disk state. That's the
// whole point: code rev (different MRENCLAVE) keeps the keypair;
// signing-key rotation invalidates state, which we want as a tripwire
// against "we just lost the offline production signing key."
//
// Why AES-GCM and not EGo's enclave.Seal? EGo 1.8 doesn't expose a
// Seal helper — that was added much later. The 16-byte CPU seal key
// is the lowest-level primitive that's stable across the EGo
// versions our reproducible-build pipeline pins. Stretching it to 32
// bytes via the GCM nonce is unnecessary; AES-128-GCM is plenty for
// at-rest secrecy of a snapshot rewritten every few seconds.

const (
	sealNonceSize = 12 // AES-GCM standard
	sealTagSize   = 16
)

// sealWrap encrypts `plaintext` with a CPU-derived AES-128-GCM key
// bound to MRSIGNER+productID. On-disk bytes are opaque to host
// root; only an enclave signed by the same release key can recover
// them.
func sealWrap(plaintext []byte) ([]byte, error) {
	key, _, err := enclave.GetProductSealKey()
	if err != nil {
		return nil, fmt.Errorf("GetProductSealKey: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes.NewCipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("cipher.NewGCM: %w", err)
	}
	nonce := make([]byte, sealNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("rand nonce: %w", err)
	}
	// Output layout: nonce || ciphertext || tag (NewGCM seals tag
	// into the same byte slice as ciphertext via dst[:0]).
	out := make([]byte, sealNonceSize, sealNonceSize+len(plaintext)+sealTagSize)
	copy(out, nonce)
	out = gcm.Seal(out, nonce, plaintext, nil)
	return out, nil
}

// sealUnwrap is the inverse of sealWrap. Returns an error if the
// CPU-derived key doesn't authenticate the input — which happens
// when the bytes were sealed by a different MRSIGNER (signing-key
// drift) or aren't sealed at all (legacy plaintext).
func sealUnwrap(sealed []byte) ([]byte, error) {
	if len(sealed) < sealNonceSize+sealTagSize {
		return nil, fmt.Errorf("sealed blob too short (%d bytes)", len(sealed))
	}
	key, _, err := enclave.GetProductSealKey()
	if err != nil {
		return nil, fmt.Errorf("GetProductSealKey: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes.NewCipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("cipher.NewGCM: %w", err)
	}
	nonce := sealed[:sealNonceSize]
	ct := sealed[sealNonceSize:]
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("gcm.Open: %w", err)
	}
	return plain, nil
}

func sealAvailable() bool { return true }
