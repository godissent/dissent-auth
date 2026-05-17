//go:build !ego

package main

import "errors"

// Dev (non-enclave) stubs. The binary built this way is for local
// integration testing only — `go test ./...` and `go run .` on a
// plain laptop where there's no SGX hardware to seal against. We
// pass plaintext through unchanged so the test harness can boot,
// but [sealAvailable] returns false so the host can refuse to come
// up against existing on-disk state without an explicit
// `DISSENT_AUTH_ALLOW_PLAINTEXT_STATE=1` env opt-in.
//
// Production builds use //go:build ego (see seal_ego.go) and route
// through enclave.SealWithProductKey instead.

func sealWrap(plaintext []byte) ([]byte, error) {
	return plaintext, nil
}

func sealUnwrap(sealed []byte) ([]byte, error) {
	if len(sealed) == 0 {
		return nil, errors.New("empty input")
	}
	return sealed, nil
}

func sealAvailable() bool { return false }
