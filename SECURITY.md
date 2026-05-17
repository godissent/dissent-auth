# dissent-auth — security model + disclosure

## What the enclave is for

`dissent-auth` runs inside an Intel SGX enclave and is the entire
identity-blind authentication layer for dissent:

  - **Anonymous tokens.** Subscribers prove their right to use the VPN
    via a bmail Ed25519 signature or a vp.net subscription token, and
    in exchange receive RFC 9474 blind-RSA tokens. Each token is
    presented to one VPN region, verified offline by the region using
    the enclave's public key, and spent. There is no per-subscriber
    audit trail of which region was visited — the issuer signs blinded
    inputs, never the unblinded tokens.
  - **Regions manifest signing.** The Ed25519 keypair that signs the
    list of VPN regions + their endpoints + their attestation pins
    lives inside the enclave, so the operator cannot point a client at
    an attacker-controlled region without going through the
    enclave-attested flow.
  - **Attestation.** `/attestation` returns a fresh DCAP quote whose
    `report_data` binds the live issuer + manifest public keys to the
    enclave's MRENCLAVE. Clients verify the chain to Intel's PCK root
    + the MRENCLAVE pin (this repo) + the `report_data` binding before
    trusting any key.

## In-scope security claims

These are the claims this repository's source must hold up:

1. **Issuer unlinkability** — the enclave operator cannot link an
   issued (blind) token to the redeem (unblinded) token. RFC 9474
   blind RSA + the enclave never logging unblinded values is what
   makes this hold.
2. **Key sealing** — both the issuer RSA-2048 keypair and the manifest
   Ed25519 keypair are generated inside the enclave at first boot and
   sealed under MRENCLAVE-Unique. A new build with a different
   MRENCLAVE cannot unseal them. This binds the keys to *this exact
   source*.
3. **No plaintext credential exfiltration** — bmail entitlement
   assertions and vp.net subscription tokens are verified inside the
   enclave; only an opaque OK/NotOK + the resulting blind-signature
   leave the enclave boundary. The enclave does not write
   subscriber identifiers to disk or to logs.
4. **Manifest authenticity** — every region listed in `/regions` is
   signed by the enclave-held Ed25519 key. A network attacker cannot
   inject a region without forging that signature.
5. **MRENCLAVE reproducibility** — a clean rebuild from this source
   tree on EGo 1.8.1 produces a byte-identical MRENCLAVE to the value
   in `enclave/mrenclaves/dissent-auth.mrenclave`. The whole point of
   publication.

## Out of scope

  - **The operator (VP.net LLC).** The operator can deny service,
    refuse to honor an issued token, take the box offline, or rotate
    the MRENCLAVE (which invalidates all sealed keys + tokens). The
    operator cannot link tokens to subscribers, sign a region they
    haven't compiled into the enclave, or impersonate the
    `/attestation` endpoint with a forged quote.
  - **Cloudflare.** Outer TLS to `auth.anonpop.com` terminates at
    Cloudflare. A compromised CF can DoS, throttle, or replace
    response bodies in flight — but cannot forge a valid Intel-signed
    DCAP quote with our MRENCLAVE, and the client's inner Noise +
    blind-RSA verification catches body-replacement. (The client
    pins Cloudflare's certificate chain via Mozilla roots; a
    state-actor MITM with a CF-trusted cert would still hit the
    Noise + MRENCLAVE checks.)
  - **The SGX trusted computing base** — Intel CPU bugs (Spectre,
    Foreshadow, etc.) that allow a malicious OS to extract enclave
    secrets sit outside the enclave's security boundary. We update
    the minimum TCB SVN in the manifest's `auth_attestation.min_tcb_svn`
    field as Intel publishes patched microcode; running on an
    unpatched CPU below that floor is the operator's responsibility.
  - **Side channels in the enclave's own code.** Constant-time crypto
    primitives (`crypto/subtle`, `crypto/ed25519`, the `blind-rsa`
    library) are used wherever a comparison touches a secret, but a
    cache-timing attacker who can co-locate on the same CPU may still
    measure cache eviction patterns. We do not claim immunity to
    Foreshadow-class attacks beyond what Intel's microcode + SGX2
    delivers natively.
  - **The single-host availability SPOF.** dissent-auth is currently a
    singleton. Loss of the box = loss of new-token issuance until
    restored. Existing tokens remain valid (regions verify offline)
    until they expire.

## Reporting vulnerabilities

Email `security@vp.net` with:

  - what you observed (commit hash, file, line number),
  - what the impact is (read-only / DoS / key disclosure / etc.),
  - and a proof-of-concept if you have one.

We aim to acknowledge within 72 hours and to patch in the running
enclave within 30 days for high-severity issues, longer for
operational reasons (MRENCLAVE rotation triggers seal-migration
work). The **publication-of-findings** carve-out in
[LICENSE.md §16](LICENSE.md) lets you publish your analysis once
either (a) the issue is fixed, or (b) 60 days have passed since
your report, whichever is sooner. There is no veto.

For non-security bugs (build doesn't reproduce, doc errors, etc.),
file a GitHub issue.
