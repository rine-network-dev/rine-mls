# rine-mls 0.2.1 — build attestation

**This is a record of one machine's build, not a reproducibility claim.** Every digest
below was read off the artifacts on the workstation that produced them. Nothing here has
been independently rebuilt, and until somebody else builds from the same inputs and gets
the same digests, the only thing it proves is which bytes were verified and published
from here. Regenerate it with `./scripts/attest-mls-artifacts.sh`; do not hand-edit it.

The artifacts themselves are gitignored — they are compiled binaries, and the registries
receive them directly. This manifest is the part of them that lives in the repository.

Generated: 2026-12-01T12:48:18Z

## Source

| | |
|---|---|
| Commit | `8d6363bc3ca35b27451f11a592f830d7ddd8bb31` |
| Working tree (`rine-mls/`) | clean |
| `rine-mls/Cargo.lock` SHA-256 | `8e2a4d6285e60c3c06625bf412f532095c40c94364b3e77e5f502827b97e3028` |

Every build site passes `--locked`, so the dependency graph is the committed
`Cargo.lock` and a resolver that wanted to move a dependency would have failed the build
(`build-mls-artifacts.sh`).

## Builder

The production box never compiles Rust; all twelve artifacts are cross-built off-box in
one pinned Docker image (`rine-mls/spike/crossbuild/Dockerfile`).

| | |
|---|---|
| Image | `rine-mls-crossbuild:pinned` |
| Image ID | `sha256:b2d3bf282501595122042e6da2f0311ed5c5b601f167c484e18725fd67e0b1dd` |
| Image created | 2026-07-22T13:56:17.64868582Z |
| Dockerfile SHA-256 | `6ade2e316b49521070e5e1ea7f650a73e501606af6e6482e8b340083968c62f1` |
| Base image | `rust:1.88-bookworm` (`sha256:af306cfa71d987911a781c37b59d7d67d934f49684058f96cf72079c3626bfe0`) |
| Base identity | CONFIRMED — every layer of `rust:1.88-bookworm` is a leading layer of the builder |

Toolchain, read out of that image:

```
rustc 1.88.0 (6b00bc388 2025-06-23)
cargo 1.88.0 (873a06493 2025-05-10)
zig 0.13.0
cargo-zigbuild 0.19.8
maturin 1.9.4
ldd (Debian GLIBC 2.36-9+deb12u10) 2.36
```

## Artifacts

SHA-256 over the exact files `./scripts/verify-mls-artifacts.sh` checks and
`./scripts/publish-package.sh --native rine-mls` uploads.

### napi addons — `crates/rine-mls-node/npm/<platform>/`

| File | Bytes | SHA-256 |
|---|---:|---|
| `npm/linux-x64-gnu/rine-mls.linux-x64-gnu.node` | 3288496 | 8a00441fd45ccc8b6d17318d7b0bc198aed1ee943116f5c817b318ef4f91bbfe |
| `npm/linux-arm64-gnu/rine-mls.linux-arm64-gnu.node` | 2483416 | 16571f43712215e49a4202250a9b6c026722acb6b39e063870ae427a6d902d9e |
| `npm/linux-x64-musl/rine-mls.linux-x64-musl.node` | 3284800 | 4c1bfd847ce0d37f18d595d617f755f36ec1a37ca77ef727418b81b5157944c1 |
| `npm/linux-arm64-musl/rine-mls.linux-arm64-musl.node` | 2478808 | a42ac8268984bf7de065f9068fe6a1283fb9ff6dc8602bfb8518f8eae1abb269 |
| `npm/darwin-x64/rine-mls.darwin-x64.node` | 6451968 | 9beb1270f3e922222db87f0d2229a113b5b57af47472ec950afd073c7a3b51f7 |
| `npm/darwin-arm64/rine-mls.darwin-arm64.node` | 5871952 | bac95813e587cb3f72e08670586254081ad76c845c0a3e0c6da3358a01bd6f73 |

### abi3 wheels — `dist-wheels/`

| File | Bytes | SHA-256 |
|---|---:|---|
| `rine_mls-0.2.1-cp39-abi3-macosx_10_12_x86_64.whl` | 2401320 | 8df935b3e415b5a38aa4a7273767faee5d8eda5a7a0054009f8d0dfb356a1a91 |
| `rine_mls-0.2.1-cp39-abi3-macosx_11_0_arm64.whl` | 2263299 | eb751065dc052389797520101301b51bac6281c1c4fc0b9805cc1e5721c02b5d |
| `rine_mls-0.2.1-cp39-abi3-manylinux_2_17_aarch64.manylinux2014_aarch64.whl` | 1167276 | 34a3a2c3aa49e31593cb31b894f4fcb4ac29715fcc3f7902e31dc5fe012b15c9 |
| `rine_mls-0.2.1-cp39-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl` | 1315250 | db5f0843c965d92f3163cd703cecbaf8d3e7c078e7a57538b56fe736ee415bdf |
| `rine_mls-0.2.1-cp39-abi3-musllinux_1_2_aarch64.whl` | 1164518 | 70f75aafedd3a81a78baff4fee6284731ca0b2cb99bc5b6ef4786f6792945eee |
| `rine_mls-0.2.1-cp39-abi3-musllinux_1_2_x86_64.whl` | 1313770 | 919264aaadecfb59e630d1842b986b4e15e7bd22e649dcc5da0368e2d3c2d980 |

## What has been checked against these bytes, and what has not

- `./scripts/verify-mls-artifacts.sh` — build stamp, declared API surface, `file`
  fingerprint, no panic-probe, on all twelve. It is a **string-presence** check: it
  cannot see a wrong signature, a panicking body or a broken ABI.
- `./scripts/smoke-mls-platforms.sh` — **executes** the addon and the wheel, running the
  bindings' own suites (a real create → add → send → decrypt round trip on the one
  ciphersuite) inside a container of the matching architecture and libc. It reaches
  four of the six platforms: `linux-x64-gnu` and `linux-x64-musl` natively,
  `linux-arm64-gnu` and `linux-arm64-musl` under qemu emulation.
- **`darwin-x64` and `darwin-arm64` are executed by nothing.** No container on a Linux
  host runs Darwin. Those two artifacts are cross-compiled, stamped and string-checked,
  and have never been loaded. "Proven on six platforms" is not a sentence this project
  may write.
