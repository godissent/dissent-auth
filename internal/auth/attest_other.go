//go:build !linux

package auth

import (
	"net/http"
)

// handleAttestation on non-Linux platforms is intentionally a stub.
//
// EGo's `enclave.GetRemoteReport` issues a Linux-specific syscall
// (number 1000) directly; on darwin/* the kernel doesn't recognize
// it and the runtime kills the process with SIGSYS — recover()
// can't catch that because it's a signal, not a panic. So we just
// don't link the EGo package on non-Linux.
//
// In practice this just affects dev builds on macOS — production
// always runs Linux. The wire response says "not running in an
// SGX enclave" so the dissent GUI's pre-connect audit on Mac dev
// builds renders the same as it does in production when the
// binary is intentionally not in an enclave.
func (c *CoreState) handleAttestation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed\n", http.StatusMethodNotAllowed)
		return
	}
	http.Error(w, "not running in an SGX enclave (non-Linux build)\n", http.StatusServiceUnavailable)
}
