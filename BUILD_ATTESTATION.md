# rine-mls 0.2.2 — build attestation

**This is a record of one machine's build, not a reproducibility claim.** Every digest
below was read off the artifacts on the workstation that produced them. Nothing here has
been independently rebuilt, and until somebody else builds from the same inputs and gets
the same digests, the only thing it proves is which bytes were verified and published
from here. Regenerate it with `./scripts/attest-mls-artifacts.sh`; do not hand-edit it.

The artifacts themselves are gitignored — they are compiled binaries, and the registries
receive them directly. This manifest is the part of them that lives in the repository.

Generated: 2026-12-14T15:44:54Z

## Source

| | |
|---|---|
| Commit | `73c76f1dd155518e959acea6e40ca9fb54c7a9ba` |
| Working tree (`rine-mls/`) | clean |
| `rine-mls/Cargo.lock` SHA-256 | `8e1ad2fca43a662759dc487249602b20a1c763fa0eaca18fa7f9c9ac1f7a07f1` |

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
| `npm/linux-x64-gnu/rine-mls.linux-x64-gnu.node` | 3289584 | 0a446af25c4864e369cd210e383ff6502193c6e3d630ff2c9e50943a26f3a919 |
| `npm/linux-arm64-gnu/rine-mls.linux-arm64-gnu.node` | 2484280 | 262e50f480d206f6c67f522d86a199bc894c3fc2cab42fda27b787cd18129670 |
| `npm/linux-x64-musl/rine-mls.linux-x64-musl.node` | 3286096 | 73d3b584fca2fd7f7a07c05cce524d1090d980ab79491dcf7ba12e2d31a05b3c |
| `npm/linux-arm64-musl/rine-mls.linux-arm64-musl.node` | 2479656 | 25c969e7837ef9bbffa11ba50149b7c51149f64efe4d890d5e229235026530c5 |
| `npm/darwin-x64/rine-mls.darwin-x64.node` | 6457560 | 3c493b11c59389fd37074982c45d24bd9645e87af0fd4f8e4723e13cc0055634 |
| `npm/darwin-arm64/rine-mls.darwin-arm64.node` | 5873056 | f39bd4de6f3ad8c95ead87cd9e32b032c116a324b53e81296dea427152a63bf0 |

### abi3 wheels — `dist-wheels/`

| File | Bytes | SHA-256 |
|---|---:|---|
| `rine_mls-0.2.2-cp39-abi3-macosx_10_12_x86_64.whl` | 2402868 | 5aff5218482fb0528baee5699dbf30eb6c49c2362c621f2cbb50ab9a7b65bd48 |
| `rine_mls-0.2.2-cp39-abi3-macosx_11_0_arm64.whl` | 2262317 | 13f90314c56abaef25d8d4f6e2f28b6c5333ed84ff3cc2b23a316f06710bda68 |
| `rine_mls-0.2.2-cp39-abi3-manylinux_2_17_aarch64.manylinux2014_aarch64.whl` | 1167110 | 46d8b0e1768c27d9296616feaadad2e3725187cf32a5ecf9063ba27ca45dfcdd |
| `rine_mls-0.2.2-cp39-abi3-manylinux_2_17_x86_64.manylinux2014_x86_64.whl` | 1316168 | 6b30e0b6dba59314e8cffd5641ae7ac9f71a822d61a01dbd269a58d2682fd45a |
| `rine_mls-0.2.2-cp39-abi3-musllinux_1_2_aarch64.whl` | 1164611 | 963e790f0336235234b11e1f0323c83c923a42f5f13bc2e6d6d304ad9eaf48a6 |
| `rine_mls-0.2.2-cp39-abi3-musllinux_1_2_x86_64.whl` | 1314194 | bbaa81352ed650d65d5d943cae1771e181c87762f644ae41e217bdf26171883d |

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
