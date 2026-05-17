// dissent-auth — anonymous-token issuer, EGo / SGX enclave version.
//
// This is the production auth server for the dissent project. It runs
// inside an Intel SGX enclave via Edgeless Systems' EGo runtime; the
// signing keys never leave the enclave's protected memory, and remote
// clients verify enclave identity via DCAP attestation before trusting
// the tokens this server mints.
//
// Today (hello-world milestone) this binary just answers /pubkey and
// /attestation. The full port of `src/auth/*.rs` lands incrementally
// — see README.md for the surface map.
//
// Run modes:
//
//   ego run dissent-auth          — under EGo, inside SGX enclave
//   ./dissent-auth                — plain Linux, no enclave (CI / dev)
//
// The host-vs-enclave detection is via `ego.InEnclave()`. In dev mode
// we use ephemeral keys; in enclave mode we seal/unseal via EGo's
// hardware-backed key derivation.
package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"net.anonpop/dissent-auth/internal/auth"
)

const defaultListenAddr = "0.0.0.0:9443"

func main() {
	addr := os.Getenv("DISSENT_AUTH_LISTEN")
	if addr == "" {
		addr = defaultListenAddr
	}

	statePath := envOr("DISSENT_AUTH_SEALED_STATE", "/var/lib/dissent-auth/sealed.bin")

	// Boot path:
	//   1. If a snapshot file exists, load it. Issuer + manifest
	//      keys come from there — stable across binary upgrades
	//      and (in the enclave build) sealed under MRSIGNER.
	//   2. Else generate fresh keys, build state, immediately
	//      flush so a crash before first /token/batch doesn't
	//      throw away the keypair.
	//
	// Sealed (vs plain JSON) wrap lands in a follow-up commit; for
	// now the bytes on disk are plaintext, which matches the
	// pre-SGX Rust auth's persistence layer.
	core, fresh := loadOrInit(statePath, envOr("DISSENT_AUTH_ADMIN_SECRET", "dev-admin-change-me"))
	if fresh {
		if err := saveSnapshot(core, statePath); err != nil {
			log.Fatalf("save initial snapshot: %v", err)
		}
		log.Printf("boot: generated fresh state, saved → %s", statePath)
	} else {
		log.Printf("boot: restored state from %s", statePath)
	}

	// Wire the bmail pubkey resolver. /token/batch verifies the
	// caller's Ed25519 signature against the pubkey returned by
	// bmail's /auth/keys endpoint; without this the handler 503s.
	// Default points at the production fullxp.net bmail instance,
	// matching the dissent CLI's default --bmail-url.
	bmailURL := envOr("DISSENT_AUTH_BMAIL_URL", "https://fullxp.net/api")
	core.SetBmailLookup(&auth.HTTPBmail{BaseURL: bmailURL})
	log.Printf("boot: bmail lookup → %s", bmailURL)

	// Wire the VP.NET subscription verifier — the second identity
	// provider. Clients with a VP.NET subscription can mint anonymous
	// tokens with `vpnet_token` instead of bmail-Ed25519 signatures.
	// Default URL matches what vpnet-desktop's daemon uses for
	// `account` lookups (see environment.cpp's apiv2 base).
	vpnetURL := envOr("DISSENT_AUTH_VPNET_URL", "https://vp.net/_rest/Network/VPN:apiV2")
	core.SetVpnetVerify(&auth.HTTPVpnet{BaseURL: vpnetURL})
	log.Printf("boot: vpnet verify → %s", vpnetURL)

	log.Printf("boot: issuer key_id=%s manifest_pubkey=%s", core.KeyIDHex(), core.ManifestPubkeyB64())

	mux := http.NewServeMux()
	core.RegisterRoutes(mux)

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	// Look for the CF Origin Cert at well-known paths. When present,
	// serve TLS — this is the expected mode behind Cloudflare's Full
	// (Strict) mode. Without certs, fall back to plain HTTP for local
	// dev / CI smoke tests.
	certPath := envOr("DISSENT_AUTH_TLS_CERT", "/etc/dissent/origin.crt")
	keyPath := envOr("DISSENT_AUTH_TLS_KEY", "/etc/dissent/origin.key")

	go func() {
		var err error
		if fileExists(certPath) && fileExists(keyPath) {
			log.Printf("listening on https://%s (TLS via %s)", addr, certPath)
			err = srv.ListenAndServeTLS(certPath, keyPath)
		} else {
			log.Printf("listening on http://%s (plain — TLS cert not found at %s)", addr, certPath)
			err = srv.ListenAndServe()
		}
		if err != nil && err != http.ErrServerClosed {
			log.Fatalf("listen: %v", err)
		}
	}()

	// Periodic snapshot flush — captures rate-limit bucket
	// churn + heartbeat-tail churn (well, heartbeats aren't
	// persisted; rate buckets are). Interval is generous because
	// the only thing time-sensitive is rate-limit state: after a
	// crash we'd lose ≤60s of charges, which is acceptable —
	// worst case a user gets to mint slightly more than the cap.
	stopFlush := make(chan struct{})
	go func() {
		t := time.NewTicker(60 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if err := saveSnapshot(core, statePath); err != nil {
					log.Printf("periodic save: %v", err)
				}
			case <-stopFlush:
				return
			}
		}
	}()

	// Graceful shutdown on SIGTERM so systemd's stop is clean.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop
	log.Printf("shutting down")
	close(stopFlush)
	// One last flush before exit so any rate-bucket / revoke
	// since the last tick lands on disk.
	if err := saveSnapshot(core, statePath); err != nil {
		log.Printf("final save: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

// loadOrInit returns either a state restored from `path` or a
// fresh state with newly-generated keys. Second return reports
// whether a fresh state was created (so the caller can do a
// first-time flush).
func loadOrInit(path, adminSecret string) (*auth.CoreState, bool) {
	raw, err := os.ReadFile(path)
	if err == nil && len(raw) > 0 {
		// On-disk bytes are sealed under MRSIGNER+productID. Any
		// enclave built from the same release signing key can
		// unseal them — that's what makes binary upgrades operable
		// without rotating client tokens. See seal_ego.go.
		plain, unsealErr := sealUnwrap(raw)
		if unsealErr != nil {
			// Three cases that all land here:
			//   1. We changed signing key (MRSIGNER drift). Sealed
			//      state from the old key is unrecoverable.
			//   2. Bytes are pre-sealing legacy plaintext JSON.
			//   3. File was truncated / hardware corruption.
			// In dev mode (sealAvailable=false) we tolerate legacy
			// plaintext so `go run .` keeps working against an
			// existing dev sealed.bin. In an enclave we refuse —
			// silently booting fresh would invalidate every
			// outstanding client token, an outage looking like a
			// bug we'd hunt for hours.
			if sealAvailable() {
				log.Fatalf("read %s: unseal failed (%v) — refusing to boot. "+
					"If this is a deliberate state reset (new MRSIGNER), "+
					"`rm %s` and restart. If MRSIGNER unexpectedly changed, "+
					"investigate the signing key before proceeding.", path, unsealErr, path)
			}
			log.Printf("loadOrInit: unseal failed (%v) — falling back to plaintext (dev mode)", unsealErr)
			plain = raw
		}
		var snap auth.CoreSnapshot
		if err := json.Unmarshal(plain, &snap); err != nil {
			log.Fatalf("snapshot at %s is corrupt: %v", path, err)
		}
		c, err := auth.FromSnapshot(&snap)
		if err != nil {
			log.Fatalf("FromSnapshot: %v", err)
		}
		_ = adminSecret
		return c, false
	}
	if err != nil && !os.IsNotExist(err) {
		log.Fatalf("read %s: %v", path, err)
	}

	c := auth.NewCoreState(adminSecret)
	issuer, err := auth.GenerateIssuerKey()
	if err != nil {
		log.Fatalf("generate issuer key: %v", err)
	}
	c.SetIssuer(issuer)
	mk, err := auth.GenerateManifestKey()
	if err != nil {
		log.Fatalf("generate manifest key: %v", err)
	}
	c.SetManifestKey(mk)
	return c, true
}

// saveSnapshot serializes the state, seals it under MRSIGNER+productID,
// and atomically writes via rename. Atomic so a crash mid-write doesn't
// leave a half-byte file on disk (and unparseable on next boot). The
// sealed bytes are opaque to host root — only an enclave signed with
// the same release key can unseal them.
func saveSnapshot(c *auth.CoreState, path string) error {
	snap, err := c.Snapshot()
	if err != nil {
		return err
	}
	plain, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	sealed, err := sealWrap(plain)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, sealed, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("writeJSON: %v", err)
	}
}

func envOr(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

func fileExists(p string) bool {
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

