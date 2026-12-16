# Direct dependency record

This file records the direct third-party dependencies of the VeilRAG workspace
under the [dependency policy](docs/supply-chain-security.md#21-dependency-policy).
`veilrag-core` and `veilrag-cli` have no third-party direct dependencies. The
only direct third-party dependency is `zeroize` in `veilrag-extract`.

Review date: 2026-12-16. Toolchain: Rust 1.100.1 (pinned by
`rust-toolchain.toml`). Snapshot: `9ab6e9638527689115ade2d9accf579042d9a20d`
plus the uncommitted T05 implementation changes.

## `zeroize` 1.9.2

- **Declared in:** `crates/veilrag-extract/Cargo.toml`
- **Requirement:** `zeroize = { version = "1.9.2", default-features = false }`
- **Locked version:** `1.9.2` with checksum
  `85ccff8a4805aba1eaa4cd4afcd49f7557dd2cf5fd79ffc37f8959466effc5aa` in
  `Cargo.lock`.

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
  are disabled. The optional production dependencies `serde` and
  `zeroize_derive` are not resolved. `criterion` is a package dev-dependency
  for upstream benchmarks and is not part of the workspace build or
  `Cargo.lock`.

### Transitive and build-time review

Commands run from the workspace root:

```sh
cargo tree --workspace --locked -e all --prefix depth
cargo tree -p veilrag-extract --locked -e features -f "{p} features={f}"
cargo tree --workspace --locked -e build
```

Observed results:

- The only third-party package in the workspace tree is `zeroize v1.9.2`;
  there are no normal or build transitive dependencies.
- Both `veilrag-extract` and `zeroize` report an empty feature list.
- The build-dependency tree contains only workspace crates (`veilrag-cli`,
  `veilrag-core`, `veilrag-extract`), confirming no `build.rs` or proc-macro
  dependency is pulled from this crate.

### Advisory and CI status

`cargo-audit` and `cargo-deny` are not installed in the local audit
environment (`cargo audit --version` and `cargo deny --version` returned
"no such command"). Continuous advisory monitoring and `deny.toml` enforcement
remain T10.4 and T10.5; this record does not claim an advisory audit was run.
