# dissent-auth (verifiable SGX)

```
                   ▁       ▗▌
                   ▝▙▁  ▙  ▐▊ ▗▌ ▃▛
                ▗▁▗ ▜█▃ ▜▙ ██▕█▆▀█ ▂ ▂▞
              ▃▁ ▜▇▉ ██▙▝▊▗██▕▛▘▗▙▇▉▇▀ ▂▄▖
            ▁  ▀▇▅▂▀▚▝██▙ ▐██ ▗ ▟█▀▘▃▆█▛▔▁▂
             ▝▚▄▝▜█▇▃ ▜██▌▐██▗▍▗▀▂▅██▛▔▄▀▔
            ▗▆▅▟▛ ▂▃▃▂ ███▕██▛ ▗▟▛▀▂▂▁▀▜█▛▀▀▔
         ▁▂▃▃▃▂▔▖▜▄▅▄▛▜▃▀▀▎▜█  ▀▗▆▜▙▄▟▀▄ ▅▅▄▃▂▁
        ▔▔▔▀▀█▎▞▟▘  ▗▖▚▜▆██▞▚▆█▅▛▟▚▃  ▀▖▚▐▛▔▔▔▔
         ▗▆▀▀▜▕▍▌   ▔▔▐▐████████▌▍▝▀   ▐▐ ▀▀▀▘
           ▂▖ ▅▙▀▂   ▂▝▟█▛▜██▀██▙▚▁   ▗▘▟▖▜▅▂
          ▝▀ ▄▀██▅█▇█▅████▆██▆███▇▟▇▇▇▅██▀ ▔▀▘
             ▜█▅▛▀████████████████████▀▜▅█ ▚▖
              ▀███▇▇▇▇▇▇▇▆▆▅▅▅▆▆▆▆▆▆▆▆██▛▘  ▔
            ▂▃▄ ▃▃▀▀▜████████████████▛▀▔
         ▃▆█▛▀▀ ▀▀▜█▆▃▔▜▀▀▀▀▀▀▀▀▀█▃▄▅▇█▍
       ▗▅▔▘        ▔▀▃▙▞▜████████████▌▜▄▇▏
      ▗█▛            ▝▜█ ▜████████▀▔▔▁ █▎
      ▟▊              ▝█▋▝█████████▛▀▀  ▁▂▁
     ▕▁▋    ▁▇▇▇▇▁▎    ▍▊ ▀▀▀▀▀▜█▌     ▝▔▉▔▌
      █▊    ▐█▌ ██▎   ▗█▋ ▕▘  ▐        ▔▔▔▀▘
      ▝█▖   ▔▐▙▅▛▔▏   ▟▛ ▃▕▎  ▝▁▂▂▃▃▖ ▗▇▇▆▖
       ▝▛▘▂         ▂▀▛ ▃▀▀▀▀▀▀▀▀██▃  ▔▟▀▜▘
         ▀▜▇▅▄▃ ▃▄▆█▀▘▗▇█▍      ██▃▔
           ▔▔▀▘▝▀▀▔▁▅ ▇██▌     ▕███▆▆▅ ▂
                   ▀ ▀▀▔▔       ▔▔▀▀▘▝▘▔
```

This repository contains the source code that runs inside the Intel SGX
enclave backing [auth.anonpop.com](https://auth.anonpop.com) — the
identity-blind authentication service for [dissent](https://godissent.com),
a censorship-resistant VPN.

| Enclave | What it does |
|---|---|
| `dissent-auth` | Blind-signs anonymous tokens for paid VPN sessions; mints and signs the regions manifest; verifies bmail / vp.net subscription assertions. The entire credential issuance path runs inside SGX, so neither the server operator nor an attacker who roots the host can link a token back to the subscriber that minted it. |

The point of publishing it is to let anyone reproduce the **exact**
enclave binary that auth.anonpop.com is running, hash it, and compare
to the MRENCLAVE value in the live attestation report served at
`https://auth.anonpop.com/attestation`. If the rebuilt MRENCLAVE
matches the live one, you have proof that the code minting your
anonymous tokens is **byte-identical** to the code in this
repository.

## Build it yourself

You need Linux + the EGo SDK at version 1.8.1. The byte output of
`ego-go build` depends on the build host, so a macOS or Windows host
will not match the published Linux MRENCLAVE. To reproduce on a
non-Linux machine, use Docker:

```
git clone https://github.com/godissent/dissent-auth.git
cd dissent-auth
docker run --rm -v "$PWD":/src -w /src ghcr.io/edgelesssys/ego-dev:v1.8.1 make all
```

On Linux with EGo 1.8.1 installed natively, the Docker step is
unnecessary:

```
git clone https://github.com/godissent/dissent-auth.git
cd dissent-auth
make all
```

`make all` builds and signs the enclave with a throwaway signing key
(signing key only affects MRSIGNER, not MRENCLAVE), then prints the
MRENCLAVE value. It should match `enclave/mrenclaves/dissent-auth.mrenclave`.
Mismatch means **either** your build host produced different bytes
(different EGo version, glibc version, etc.) **or** the published
expected value is stale.

## Verifying what auth.anonpop.com is running

`https://auth.anonpop.com/attestation` returns the live DCAP quote.
The browser-side `/verify` page at [godissent.com/verify](https://godissent.com/verify)
fetches it, validates against Intel's attestation chain (PCS), and
compares the measurement to the value published in this repository's
latest GitHub release.

You can run the same check by hand. The quote is in
`/attestation`'s `quote_b64` field; the embedded MRENCLAVE is at
quote offset 112..144 (after the standard DCAP header):

```
curl -s https://auth.anonpop.com/attestation \
  | jq -r .quote_b64 | base64 -d \
  | dd bs=1 skip=128 count=32 2>/dev/null | xxd -p -c 64
# expected: contents of enclave/mrenclaves/dissent-auth.mrenclave
```

(The `dd` offset accounts for the 16-byte EGo Open Enclave header
plus the 96-byte DCAP quote header — see `cmd/dissent-auth/main.go`
for the precise layout. A scripted version of this comparison lives
at `https://godissent.com/verify/cli.sh`.)

## The full verification chain

Three independent claims need to verify before you should trust a
token minted by auth.anonpop.com:

1. **Intel says the enclave is real.** The DCAP quote chains up to
   Intel's PCK root (baked into every SGX2 CPU and into our client
   binaries). Live verification: `dcap-qvl verify` or browser-side
   in `/verify`.
2. **The enclave is THIS enclave.** The MRENCLAVE inside the quote
   matches the value in this repository's
   `enclave/mrenclaves/dissent-auth.mrenclave`. This rules out
   "Intel-real, but different code." Compare against `make all`
   output above.
3. **The keys are bound to the enclave.** The DCAP quote's
   `report_data` field (64 bytes) is
   `SHA256(issuer_public_key_der) || SHA256(manifest_pubkey)`.
   The `/pubkey` endpoint returns those raw keys; their hashes must
   match the bytes in `report_data`. This rules out the operator
   pairing a real attestation quote with their own keys.

The dissent client (`src/attest.rs`) performs (1) and (3)
automatically on every refresh. (2) is the human verification that
links the live enclave to the public source — that's what this
repository exists for.

## What's in here

```
cmd/dissent-auth/             Enclave entry point (single main package).
internal/                     Every internal Go package transitively pulled
                              into the enclave compilation. Nothing else —
                              the broader dissent monorepo holds region
                              servers, GUI, build/deploy tooling and is NOT
                              published here.
enclave/dissent-auth.json     EGo enclave config. heapSize, productID, and
                              securityVersion all hash into MRENCLAVE.
enclave/mrenclaves/           Expected MRENCLAVE per release. Must match
                              `make all` output.
.github/workflows/build.yml   CI verification: rebuilds + asserts MRENCLAVE.
Makefile                      Reproducible build commands.
LICENSE.md                    SAFE license + reproducibility verification
                              and publication-of-findings addenda.
SECURITY.md                   Threat model, in-scope and out-of-scope
                              security claims, vulnerability reporting.
```

## License

Source Available For Examination (SAFE) — see [LICENSE.md](LICENSE.md).
Inspection / audit / non-commercial research permitted; redistribution,
production deployment, and commercial use require prior written
approval from VP.net LLC.

Two addenda apply to this repository specifically:

  - **§15 (reproducibility)** — building from this source to verify
    that your rebuilt MRENCLAVE matches the live one served at
    `auth.anonpop.com/attestation` is permitted without prior approval.
    That is the entire point of publication.
  - **§16 (publication of findings)** — you may publish your
    independent analysis, audit notes, blog posts, conference talks,
    or academic papers describing what you observed in this source
    without prior approval, so long as you give a private heads-up at
    least 60 days before publishing anything that names a specific
    unfixed vulnerability. Routine cryptographic critique, design
    commentary, "I tried to break it and here's what I found"
    write-ups — no approval, no embargo, no review.

## Reporting vulnerabilities

See [SECURITY.md](SECURITY.md) for the threat model and the disclosure
process. The short version: report to `security@vp.net`, give
us 60 days before naming an unfixed vulnerability publicly, and the
publication-of-findings carve-out (§16 above) covers everything else.

## Main project

The dissent product, region infrastructure, GUI, marketing site, and
full source live elsewhere. This repository is the verifiable enclave
subset.
