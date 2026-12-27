# Direct and transitive dependency record

This file records the direct third-party dependencies of the VeilRAG workspace
and their locked graph under the
[dependency policy](docs/supply-chain-security.md#21-dependency-policy).

`veilrag-cli` has no direct third-party dependencies. `veilrag-core` declares
Cargo requirements `serde_core = "1.0.230"` (semver caret `^1.0.230`) and
`serde_json = "1.0.157"` (`^1.0.157`) for future filesystem-free manifest
parsing and serialization (T16). `veilrag-extract` declares `zeroize = "1.9.2"`
(`^1.9.2`) and `sha2 = "0.11.3"` (`^0.11.3`, compatible `<0.12.0`) for wiping
extraction buffers and future bounded SHA-256 identity (T12/T17). `Cargo.toml`
requirements are caret-compatible semver ranges, not exact pins; `Cargo.lock`
fixes the exact resolved versions recorded below. T11.2 only updates manifests,
the lockfile and dependency/security records; no production or test source code
consumes the new dependencies yet. Planned T15 sanitizer clearing keeps
`veilrag-core` on borrowed ranges where possible and reuses this existing
workspace `zeroize` dependency for any core-owned sensitive storage subject to
dependency policy; no new third-party crate is required under T11.

Review date: 2026-12-27. Toolchain: Rust 1.100.1 (pinned by
`rust-toolchain.toml`). Snapshot:
`2d2618f8063a735c704e45385f71718b17232227` plus the uncommitted T11.2 changes.

## Direct dependency summary

- **`veilrag-core`**
  - `serde_core = { version = "1.0.230", default-features = false, features = ["alloc"] }`
  - `serde_json = { version = "1.0.157", default-features = false, features = ["alloc"] }`
- **`veilrag-extract`**
  - `zeroize = { version = "1.9.2", default-features = false }` (unchanged)
  - `sha2 = { version = "0.11.3", default-features = false }`
- **`veilrag-cli`**: no third-party direct dependencies (workspace crates only).

## `zeroize` 1.9.2

- **Declared in:** `crates/veilrag-extract/Cargo.toml`
- **Requirement (Cargo semver):** `zeroize = { version = "1.9.2", default-features = false }`, caret-compatible `^1.9.2` (`>=1.9.2, <2.0.0`), not an exact pin.
- **Locked version:** exact `1.9.2` resolved in `Cargo.lock` with checksum
  `85ccff8a4805aba1eaa4cd4afcd49f7557dd2cf5fd79ffc37f8959466effc5aa`.

### Purpose and std alternative

`veilrag-extract` owns extracted UTF-8 text buffers, temporary read scratch
buffers and the recovered buffer from invalid UTF-8 conversion. They must be
wiped on drop without relying on optimization-sensitive ordinary writes. Rust
standard library alternatives do not provide a stable zeroization primitive
that guarantees the compiler does not elide the clears; implementing volatile
or inline-assembly writes ourselves would require `unsafe`, while the workspace
and crate forbid `unsafe_code`. `zeroize` provides panic-free volatile/barrier
clearing through safe APIs in our crate.

Our code uses only the core `Zeroize` implementations for byte slices, arrays
and `Vec` spare capacity (`as_mut_slice().zeroize()`, `[u8; N]` and
`spare_capacity_mut().zeroize()`). The crate's `Vec`/`String` alloc convenience
implementations and derive macros are not used.

### License and maintenance review

- **License:** `Apache-2.0 OR MIT`, compatible with the workspace
  `MIT OR Apache-2.0` license declaration. The crate package includes
  `LICENSE-APACHE` and `LICENSE-MIT`.
- **Maintainer/upstream:** RustCrypto utilities repository,
  <https://github.com/RustCrypto/utils>; crate source metadata records Rust
  edition 2024 and `rust-version = "1.85"` (compatible with pinned 1.100.1).
- **Package integrity:** `cargo info zeroize@1.9.2` downloaded the registry
  package; its generated manifest has `build = false`, no `build.rs`, and its
  production source files are `src/lib.rs`, `src/bulk.rs`, `src/barrier.rs`,
  `src/stack.rs`, `src/x86.rs` and `src/aarch64.rs`.
- **Features:** `default-features = false`, with no features enabled at all.
  `alloc`, `std`, `derive` (`zeroize_derive`), `serde`, `simd` and `aarch64`
  are disabled. Its optional `serde` and `zeroize_derive` dependencies are not
  enabled by this crate; `serde` appears in the lockfile only through the
  lock-only `cfg(any())` edge described below, and `zeroize_derive` is absent.

## `sha2` 0.11.3

- **Declared in:** `crates/veilrag-extract/Cargo.toml`
- **Requirement (Cargo semver):** `sha2 = { version = "0.11.3", default-features = false }`, caret-compatible `^0.11.3` (`>=0.11.3, <0.12.0`), not an exact pin.
- **Locked version:** exact `0.11.3` resolved in `Cargo.lock` with checksum
  `820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c`.

### Purpose and std alternative

`veilrag-extract` will compute bounded original-byte SHA-256 identities for
trusted inventories (T12.1) and independent verification (T17). The Rust
standard library provides no cryptographic hash implementation. `sha2` is a
maintained RustCrypto implementation selected for SHA-256; implementing
cryptographic primitives ourselves is not appropriate and `#![forbid(unsafe_code)]`
would require a safe primitive. T11.2 does not add hashing code or change scan
behavior.

### License, maintenance and source review

- **License:** `MIT OR Apache-2.0`, compatible with the workspace license; the
  package includes `LICENSE-APACHE` and `LICENSE-MIT`.
- **Maintainer/upstream:** RustCrypto hashes repository,
  <https://github.com/RustCrypto/hashes>; version `0.11.3` was published
  2026-11-30 and is not yanked. Manifest metadata records Rust edition 2024 and
  `rust-version = "1.88"` (compatible with pinned 1.100.1).
- **Package integrity and scripts:** generated manifest records `build = false`
  and there is no `build.rs`. Production source is under `src/` (`lib.rs`,
  `block_api.rs`, `consts.rs`, `sha256*`, `sha512*`). Upstream contains
  cfg-gated `unsafe` SIMD/architecture intrinsics (for example x86 SHA-NI/AVX2,
  AArch64 SHA2/SHA3 and wasm simd128); it does not compile an external C or
  assembly toolchain. Workspace crates remain `#![forbid(unsafe_code)]`;
  third-party unsafe code is covered by this review, not by our crate lint.
- **Features:** `default-features = false` disables default `alloc` and `oid`,
  and optional `zeroize` is disabled. `alloc`, `oid` and `zeroize` are all
  disabled. Upstream dependencies still enable `digest`'s default `block-api`
  feature, pulling `block-buffer`/`hybrid-array`/`typenum` and
  `crypto-common`/`hybrid-array`. `sha2` depends on `cfg-if` and, only for
  `x86`, `x86_64` and `aarch64`, `cpufeatures` 0.3.2 (whose target-specific
  `libc` edge is not active on the host or i686 Windows trees; see below).

## `serde_core` 1.0.230

- **Declared in:** `crates/veilrag-core/Cargo.toml`
- **Requirement (Cargo semver):** `serde_core = { version = "1.0.230", default-features = false, features = ["alloc"] }`, a caret-compatible range `^1.0.230` (`>=1.0.230, <2.0.0`), not an exact pin.
- **Locked version:** exact `1.0.230` resolved in `Cargo.lock` with checksum
  `10d1b8f4d9b0d838d1d99669695e4f1624eee663c864b8082bf19e9ee97d9d28`.

### Purpose and std alternative

`veilrag-core` must implement strict manual `Deserialize`/`Serialize` visitors
for manifest parsing and evidence generation (T16), including duplicate-key,
unknown-field, nesting and decoded-length checks that a derived or generic
`Value` parse would not enforce. Serde traits are not in the standard library;
`serde_core` provides the trait definitions without the `serde` derive facade.
The upstream README explicitly permits direct `serde_core` use in crates that
handwrite Serde trait implementations. `serde_json` already depends on this
exact version, so declaring it directly adds no additional locked package.

### License, maintenance and source review

- **License:** `MIT OR Apache-2.0`, compatible with the workspace license; the
  package includes `LICENSE-APACHE` and `LICENSE-MIT`.
- **Maintainer/upstream:** Serde team repository,
  <https://github.com/serde-rs/serde>; version `1.0.230` was published
  2026-12-08 and is not yanked. Manifest metadata records Rust edition 2021 and
  `rust-version = "1.71"` (compatible with pinned 1.100.1).
- **Build script and features:** `default-features = false` disables default
  `std` and `result`; only `alloc` is enabled (required to match
  `serde_json`'s alloc-only build and expose owned `String`/`Vec` impls).
  `rc` and `unstable` are disabled. Its `build.rs` writes a private module under
  `OUT_DIR` and runs `rustc --version` to set compatibility cfgs; it performs no
  network access or external project build. Its manifest has a
  `cfg(any())`-gated `serde_derive` entry that is resolved into `Cargo.lock`
  but never built (see lock-only chain below).

## `serde_json` 1.0.157

- **Declared in:** `crates/veilrag-core/Cargo.toml`
- **Requirement (Cargo semver):** `serde_json = { version = "1.0.157", default-features = false, features = ["alloc"] }`, caret-compatible `^1.0.157` (`>=1.0.157, <2.0.0`), not an exact pin.
- **Locked version:** exact `1.0.157` resolved in `Cargo.lock` with checksum
  `debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc`.

### Purpose and std alternative

`veilrag-core` needs a maintained JSON parser/serializer for strict manifest
input validation and bounded artifact output (T16). The standard library has no
JSON parser, and a hand-written parser would add avoidable correctness and
resource-limit risk. `serde_json` provides streaming `Deserializer` access for
manual `serde_core` visitors (duplicate-key and schema checks stay in
`veilrag-core`) and bounded in-memory `from_slice`/`from_str`/`to_vec`/
`to_string` APIs. Its `alloc` feature is explicitly required: the crate
contains a `compile_error!` when neither `std` nor `alloc` is enabled. No
default `std` feature is enabled, so `from_reader`, `to_writer` and the public
`Serializer` type are unavailable; callers stay synchronous and filesystem-free
with bounded slices and owned buffers.

### License, maintenance and source review

- **License:** `MIT OR Apache-2.0`, compatible with the workspace license; the
  package includes `LICENSE-APACHE` and `LICENSE-MIT`.
- **Maintainer/upstream:** Serde JSON repository,
  <https://github.com/serde-rs/json>; version `1.0.157` was published
  2026-12-07 and is not yanked. Manifest metadata records Rust edition 2021 and
  `rust-version = "1.71"` (compatible with pinned 1.100.1).
- **Build script and features:** `default-features = false` with only `alloc`
  enabled; `std`, `preserve_order` (and optional `indexmap`/`foldhash`),
  `arbitrary_precision`, `float_roundtrip`, `raw_value` and `unbounded_depth`
  are disabled. Its `build.rs` writes a private module and emits the
  `fast_arithmetic` cfg from target architecture/pointer width; it runs no
  external command and performs no network access. Normal dependencies in the
  active graph are `memchr` (default features off), `serde_core` (default
  features off, `alloc`), `itoa` and `zmij`. Its manifest also contains a
  `cfg(any())`-gated `serde` entry resolved into `Cargo.lock` but never built.

## Transitive package review

All 21 locked third-party packages come from the crates.io registry
(`registry+https://github.com/rust-lang/crates.io-index`); none comes from a
git source. All were verified non-yanked via the crates.io version API on
2026-12-27 and all manifest checksums match the downloaded `.crate` archives.

| Package / version | Status in workspace build | License | MSRV | Build script / proc macro | Enabled features and notes |
| --- | --- | --- | --- | --- | --- |
| `block-buffer 0.12.3` | host + all targets | MIT OR Apache-2.0 | 1.85 | none | default; pulls `hybrid-array`; optional `zeroize` off |
| `cfg-if 1.0.5` | host + all targets | MIT OR Apache-2.0 | 1.32 | none | default; no dependency |
| `cpufeatures 0.3.2` | host + x86/x86_64/aarch64 | MIT OR Apache-2.0 | 1.85 | `build.rs` | no features; `build.rs` probes `rustc --print target-features`; target-specific `libc` only on listed aarch64/loongarch targets |
| `crypto-common 0.2.2` | host + all targets | MIT OR Apache-2.0 | 1.85 | none | default; pulls `hybrid-array`; optional `getrandom`/`rand_core`/`zeroize` off |
| `digest 0.11.3` | host + all targets | MIT OR Apache-2.0 | 1.85 | none | default `block-api`; optional `alloc`/`blobby`/`getrandom`/`mac`/`oid`/`rand_core`/`zeroize` off |
| `hybrid-array 0.4.16` | host + all targets | MIT OR Apache-2.0 | 1.85 | none | default; pulls `typenum`; optional `serde`/`zeroize`/`zerocopy`/`bytemuck`/`subtle`/`ctutils`/`arbitrary` off |
| `itoa 1.0.19` | host + all targets | MIT OR Apache-2.0 | 1.68 | none | default (empty); optional `no-panic` off |
| `libc 0.2.192` | target-conditional; absent host/i686 Windows tree | MIT OR Apache-2.0 | 1.65 | `build.rs` | default off (`std` off) via `cpufeatures`; target-specific for aarch64 Android/Linux/Apple and loongarch64 Linux; optional `rustc-dep-of-std` off |
| `memchr 2.8.4` | host + all targets | Unlicense OR MIT | 1.61 | none | default features off (`std`/`alloc`/`core`/`logging` off); MIT alternative satisfies policy; package includes `LICENSE-MIT`, `UNLICENSE`, `COPYING` |
| `proc-macro2 1.0.112` | **lock-only** (host + all-target actual builds exclude) | MIT OR Apache-2.0 | 1.71 | `build.rs` | locked via lock-only `serde_derive`; `proc-macro` feature listed only in all-target tree; `build.rs` may run rustc compile probes under `OUT_DIR` only if built |
| `quote 1.0.47` | **lock-only** | MIT OR Apache-2.0 | 1.71 | `build.rs` | locked via `serde_derive`; `proc-macro` feature; `build.rs` runs `rustc --version` only if built |
| `serde 1.0.230` | **lock-only** (`cfg(any())` edge of `serde_json`) | MIT OR Apache-2.0 | 1.71 | `build.rs` | default off; optional `derive` (`serde_derive`) off; `build.rs` runs `rustc --version` only if built |
| `serde_core 1.0.230` | direct, host + all targets | MIT OR Apache-2.0 | 1.71 | `build.rs` | `alloc` only; see direct section |
| `serde_derive 1.0.230` | **lock-only** (`cfg(any())` edge of `serde_core`); proc-macro | MIT OR Apache-2.0 | 1.71 | proc-macro crate; no build script | never compiled in host or i686 Windows tree; pulls `proc-macro2`/`quote`/`syn` into lockfile |
| `serde_json 1.0.157` | direct, host + all targets | MIT OR Apache-2.0 | 1.71 | `build.rs` | `alloc` only; see direct section |
| `sha2 0.11.3` | direct, host + all targets | MIT OR Apache-2.0 | 1.88 | none | defaults off; see direct section; upstream has cfg-gated unsafe SIMD intrinsics |
| `syn 3.0.10` | **lock-only** | MIT OR Apache-2.0 | 1.71 | none | locked via `serde_derive`; features `clone-impls`/`derive`/`parsing`/`printing`/`proc-macro` only in all-target tree |
| `typenum 1.20.1` | host + all targets | MIT OR Apache-2.0 | 1.41.0 | none | default + `const-generics`; optional `scale-info` off |
| `unicode-ident 1.0.27` | **lock-only** | `(MIT OR Apache-2.0) AND Unicode-3.0` | 1.71 | none | locked via lock-only proc-macro chain; package includes `LICENSE-MIT`, `LICENSE-APACHE`, `LICENSE-UNICODE`; `cargo deny` active graph does not evaluate this package |
| `zeroize 1.9.2` | direct, host + all targets | Apache-2.0 OR MIT | 1.85 | none | no features; see direct section |
| `zmij 1.0.23` | host + all targets | MIT | 1.71 | `build.rs` | default (empty); optional `no-panic` off; `build.rs` runs `rustc --version` and reads `OPT_LEVEL`; MIT alone is allowed by `deny.toml` |

### Actual build versus lock-only and all-target entries

- **Host `x86_64-unknown-linux-gnu` and `i686-pc-windows-msvc` trees** contain
  the same 14 third-party packages: `zeroize`, `sha2`, `cfg-if`, `cpufeatures`,
  `digest`, `block-buffer`, `hybrid-array`, `typenum`, `crypto-common`,
  `serde_core`, `serde_json`, `memchr`, `itoa` and `zmij`.
- **Lockfile total:** 21 third-party packages (24 packages including the three
  workspace crates). The extra seven entries are:
  - `libc 0.2.192`, target-conditional under `cpufeatures` and absent from the
    host and i686 Windows trees;
  - six lock-only entries `serde`, `serde_derive`, `proc-macro2`, `quote`, `syn`
    and `unicode-ident`. `serde_derive` (the only proc-macro crate) appears
    because `serde_core`'s manifest declares a `cfg(any())` target dependency on
    it, and `serde` appears for the analogous `cfg(any())` edge in
    `serde_json`. Cargo records these target-declared packages in
    `Cargo.lock`, so `cargo tree --target all` displays them, but neither the
    host build nor the i686 Windows build compiles or executes them.
- **Optional proc macros:** `zeroize` (via `zeroize_derive`),
  `serde` (via `derive`), `hybrid-array` and other optional features are
  disabled; no proc macro is built in the active graph. `cargo metadata` shows
  the only `proc-macro` target is lock-only `serde_derive`.

### Build script review

`cargo tree --workspace --locked -e build` lists only workspace crates because
no third-party package declares Cargo build-dependencies. Cargo metadata shows
the following build scripts in the locked graph; all were inspected:

- `serde_json 1.0.157`: writes generated private modules under `OUT_DIR` and
  sets `fast_arithmetic` from target architecture/pointer width. No commands or
  network access.
- `serde_core 1.0.230`: writes a private module under `OUT_DIR` and runs
  `rustc --version` to select compatibility cfgs. No network access.
- `cpufeatures 0.3.2`: on x86/x86_64/aarch64 runs `rustc --print
  target-features --target <fixed triple>` and writes a cfg macro under
  `OUT_DIR`. No network access.
- `zmij 1.0.23`: runs `rustc --version` and reads `OPT_LEVEL` to select cfgs.
- `libc 0.2.192` (target-conditional, not host): chooses target cfgs from
  environment values and `rustc --version`; no network access.
- `serde 1.0.230`, `proc-macro2 1.0.112` and `quote 1.0.47` (lock-only, not
  executed in host/i686 trees): `serde`/`quote` query `rustc --version`;
  `proc-macro2` can run rustc compile probes into `OUT_DIR` only if it is
  built. `serde_derive` has no build script.
- No reviewed script downloads data, invokes a shell, compiles C/assembly with a
  system compiler or writes outside Cargo's `OUT_DIR`; `rustc` itself is
  invoked by several scripts, so build-time compiler/script trust is not
  eliminated.

## Locked checksums

All entries below match `Cargo.lock`; each downloaded `.crate` archive SHA-256
was independently checked and matched its lockfile checksum.

```text
block-buffer 0.12.3       43e7eabd7bc4da18c621ff9b7b3c6709f373bc4894616cdc37a72d4cf98b5e88
cfg-if 1.0.5              4e7648175b45a9a48536d676f68d918270699102aa8dab5496df06904c914600
cpufeatures 0.3.2         792875f53bfca91efff5671af88fdc4e2522c9f2252002f23045316c3aaaba4f
crypto-common 0.2.2       ce6e4c961d6cd6c9a86db418387425e8bdeaf05b3c8bc1411e6dca4c252f1453
digest 0.11.3             f1dd6dbb5841937940781866fa1281a1ff7bd3bf827091440879f9994983d5c2
hybrid-array 0.4.16       bddab54b28b8a2c2c8b5c976a5a325b3f166910cf5b0f64f0a415e9317072a89
itoa 1.0.19               3bd1574e617a9a6c1f8f8181bd7e841e1f20e4277607ef28945765188d6284d4
libc 0.2.192              8cccbe505377e09edd634cc071be482879f2a2c6e8503a71693da34dba924308
memchr 2.8.4              4566d79b1fa17cb1520b5ec00f8d8865b2121b8e2e27a6ebbac504f45d86eb36
proc-macro2 1.0.112       98498feb02bb59e43915480cf71e8e2f2fa2e787c29705f563aab7b4a7916263
quote 1.0.47              1fbf4db142a473a8d80c26bbf18454ed458bf8d26c8219c331daecfdbd079001
serde 1.0.230             8437a8b4601ee770ce0c773480d21c760ee62f8fd64acfa662c4ab70a984f7a9
serde_core 1.0.230        10d1b8f4d9b0d838d1d99669695e4f1624eee663c864b8082bf19e9ee97d9d28
serde_derive 1.0.230      b0ae7ca74a3d1f19b1f0505dd53c9be96d8f4b54175516764124da7422cfb85e
serde_json 1.0.157        debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc
sha2 0.11.3               820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c
syn 3.0.10                4ae9ccbea3a7b0b09443036490c8f34a8b1b760fd345e5c0dae0aac718faea79
typenum 1.20.1            b6f5e870be6c3b371b77fe0ee0bafb859fa4964b4404c27de1d380043c4dda20
unicode-ident 1.0.27      a2c754d6c33795a1c324727428e5a7dedb5b06195f9890bdbcba760d3e246563
zeroize 1.9.2             85ccff8a4805aba1eaa4cd4afcd49f7557dd2cf5fd79ffc37f8959466effc5aa
zmij 1.0.23               29666d0abbfad1e3dc4dcf6144730dd3a3ab225bbbdac83319345b1b44ccfc1b
```

## Tree, check and advisory evidence (2026-12-27, local)

Commands run from the workspace root with Rust 1.100.1:

```sh
cargo tree --workspace --locked -e all --prefix depth
cargo tree --workspace --locked -e features
cargo tree --workspace --locked -e build
cargo tree --workspace --locked --target all -e all --prefix depth
cargo tree --workspace --locked --target all -e build --prefix depth
cargo tree --workspace --locked --target i686-pc-windows-msvc -e all --prefix depth
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --locked
cargo test --workspace --locked
cargo deny --locked check --show-stats
cargo audit --file Cargo.lock --deny warnings
```

Observed results:

- **Trees:** host and i686 Windows trees were identical (14 third-party
  packages); the host build-dependency tree contained only workspace crates;
  `--target all` exposed 21 third-party packages, including the target-
  conditional `libc` and six lock-only serde/proc-macro entries described
  above. Enabled features match the direct/transitive notes above; no optional
  derive, std, network, async, HTTP, database or FFI feature is enabled in the
  active graph.
- **Workspace checks:** `cargo fmt --all -- --check` exited 0; `cargo clippy
  --workspace --all-targets --locked -- -D warnings` exited 0; `cargo build
  --workspace --locked` exited 0; `cargo test --workspace --locked` exited 0
  with 647 passed, 0 failed, 0 ignored across workspace unit/integration/doc
  test targets. Cargo emits expected `unused_dependencies` warnings for the
  newly declared `sha2` and `serde_json` because T11.2 intentionally adds no
  consumer source; Clippy still passed the `-D warnings` invocation.
- **`cargo deny` 0.22.3:** `cargo deny --locked check --show-stats` exited 0:
  `advisories ok: 0 errors, 0 warnings, 0 notes`; `bans ok: 0 errors, 0
  warnings, 0 notes`; `licenses ok: 0 errors, 0 warnings, 18 notes`; `sources
  ok: 0 errors, 0 warnings, 0 notes`. `cargo deny --locked list` reported
  allowed MIT/Apache-2.0 expressions for the active graph, with `memchr`'s
  `Unlicense OR MIT` accepted via MIT; it did not include the six lock-only
  serde/proc-macro packages, including `unicode-ident`'s `Unicode-3.0`
  component (manually reviewed above).
- **`cargo audit` 0.23.0:** `cargo audit --file Cargo.lock --deny warnings`
  exited 0 after loading 1691 RustSec advisories and scanning `Cargo.lock`
  (24 crate dependencies); no vulnerability or denied warning was reported.
- **Local limits and unverified items:** hosted CI, the i686 Windows compile
  check and offline network-syscall evidence were not run for this snapshot;
  `cargo-auditable`, SBOMs and release checksums remain roadmap items. No
  source code consumes the new dependencies yet, so runtime behavior is
  unchanged and T12/T16/T17 still own adapter/parser tests. `cargo deny`'s
  active graph excludes lock-only entries; if a future build enables serde
  derive/proc-macro code, the `Unicode-3.0` license notice must be accepted and
  the policy re-reviewed, and `sha2` brings upstream unsafe SIMD code that
  workspace lints do not cover.
