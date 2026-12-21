# T10 · Establish security and release checks

## Scope and plan

T10.1–T10.8 cover release licensing, private reporting, a defensive STRIDE
model, locked dependency checks, offline execution and bilingual release
instructions. The clean task branch started from `origin/main` at
`f34b8eae57c1dbe5d552cfe095f91e548c67f099`. The overall risk is high under
the [assignment table](agent-assignments.md). The applicable acceptance and
closure rules are the T10 release row and T00.10 in the
[testing strategy](testing-strategy.md).

## Agent assignments

| Scope | Owner and effort | Files or evidence |
| --- | --- | --- |
| Planning and binding revision | GPT-6.3 Astra medium | Read-only plan and staffing |
| Architecture | Gemini 4 Neon medium | Read-only architecture and release constraints |
| T10.1–T10.2 | DeepSeek V4.1 Flash max | License texts and security policy |
| T10.3 | DeepSeek V4.1 Flash max and Gemini Helium xhigh | Two isolated STRIDE candidates from the same base |
| T10.4–T10.5 | DeepSeek V4.1 Flash max | Dependency policy and existing CI workflow |
| T10.6–T10.7 | Coordinator | Command-only release dependency and offline checks |
| T10.8 | DeepSeek V4.1 Flash max | Both READMEs and quick-start evidence |

T10.1 uses the verbatim license exception. T10.6 and T10.7 use the
command-only exception. The planned independent comparison is Gemini 4 Neon
medium. The final review requires fresh DeepSeek Flash low mechanical
verification, Gemini 4 Neon medium black-box validation, and DeepSeek Flash
max privacy review.

## Implementation evidence

- GitHub initially reported private vulnerability reporting as disabled. The
  user authorized activation, and the same read-only API endpoint
  then returned `enabled: true`. The license and policy implementer reproduced
  the enabled state independently. No advisory was submitted.
- Locked Cargo metadata reported `MIT OR Apache-2.0` for all three packages.
  The MIT notice uses “VeilRAG contributors” as the copyright holder because
  repository history does not identify a specific owner.
- The locked, all-targets normal and build graph for CLI and core showed
  `zeroize 1.9.2` as the sole external crate. It has no enabled optional
  features. The graph contained no web, async or database runtimes.
- A locked workspace build on Ubuntu 22.04 under WSL used the pinned Rust
  version. The built CLI ran unprivileged under `unshare -n` with only
  loopback and no IPv4 or IPv6 routes. Positive and wrong-check-letter
  synthetic samples both exited 0 with complete coverage and produced one
  and zero findings respectively. `strace -fqq -e trace=%network` recorded
  zero network syscalls for each run. A separate socket-only control
  produced a trace event. Private markers were absent from the scan streams,
  and the synthetic input digests matched before and after each run.
  The optimized binary built with `cargo build --workspace --locked --release`
  repeated both outcomes with zero network syscalls.
- On the Windows baseline, formatting, strict workspace Clippy, locked build,
  427 workspace tests, all 17 corpus-quality tests and the i686 workspace
  check passed.
- The initial dependency policy rejected the two path-only CLI dependencies
  because Cargo represented them as wildcard requirements. Declaring their
  existing `0.1.0` versions satisfied the policy without changing
  `Cargo.lock`. At `0017638`, cargo-deny 0.22.3 passed all four checks,
  cargo-audit 0.23.0 scanned all four locked packages successfully, and
  actionlint 1.7.12 passed. The same snapshot passed locked Cargo metadata,
  formatting, strict Clippy and all 427 workspace tests on Windows.
- The bilingual documentation owner reproduced all v0.1.0 quick-start
  commands against a fresh locked build. All 42 cases passed, covering both
  languages, exit statuses 0 through 3, privacy, and unchanged inputs. Exit
  4 is exercised by existing workspace tests.

## Review and closure

An independent Gemini 4 Neon medium comparison scored the DeepSeek model
(`600f9dad`) at 8.93/10 and the Gemini Helium model (`2ced0345`) at
8.44/10. Both shared the same baseline. The winning model used stable test
references and mapped risks to T00. Integration corrected the buffer symbol
and added filesystem identity and unwiped metadata residuals identified by
the other candidate. Performance and test quality were unmeasured and
excluded equally from the comparison weights.

DeepSeek Flash low mechanical verification, Gemini 4 Neon medium black-box
validation and DeepSeek Flash max privacy review independently examined
`62ddabe6`. The mechanical reviewer reproduced all 427 workspace tests,
17 corpus checks, the i686 check, locked build, Clippy, cargo-deny,
cargo-audit and actionlint. Black-box validation ran all 16 quick-start
commands in the two READMEs and three network-isolated Linux scans. All
expected results matched, with no network syscalls, marker disclosures or
changed inputs. The privacy review identified inconsistent status claims
and missing zeroization residuals. The docs-only correction at `1d3fbe92`
passed a fresh DeepSeek Flash max recheck and a local check of 306 links.

| Criterion | Reviewed result | Status |
| --- | --- | --- |
| T10.1 | Canonical MIT and Apache-2.0 texts match the three Cargo license declarations. | PASS |
| T10.2 | GitHub private reporting enabled and independently confirmed before publication. | PASS |
| T10.3 | All six STRIDE categories mapped to controls, tests or residual risks and independently reviewed. | PASS |
| T10.4 | Local and [hosted pull-request cargo-deny checks](https://github.com/veilRAG/veilrag/actions/runs/50854442422/job/156959592531) passed advisories, bans, licenses and sources. | PASS |
| T10.5 | Daily audit is configured. The [manual GitHub audit](https://github.com/veilRAG/veilrag/actions/runs/50854453248/job/156959641364) passed on `8547e45` and reported the exact four locked packages and the unchanged lockfile. | PASS |
| T10.6 | Locked all-targets dependency tree contains no web, async or database runtimes. | PASS |
| T10.7 | Independent Linux binary checks verified complete scans and zero network syscalls in the isolated synthetic cases. | PASS |
| T10.8 | Independent clean locked build and both quick starts passed. Both READMEs describe the prerelease status. | PASS |

Optional workflow coverage, concurrency and lockfile parser changes were
deferred because the existing configuration meets the requested trigger
scope and reports the verified current lockfile. Scheduled auditing begins
after the workflow reaches the default branch. Token usage, quota deltas
and equivalent cost data are unavailable.

The hosted jobs ran against `8547e45b8a44473b4be6aa05652cf5062a8c4452`.
The audited lockfile SHA-256 was
`a23f4a27a09696f9ab2e3fae0412cf3de6a3bade931305de183cb8167e07a7b5`.
It contained the three VeilRAG crates at 0.1.0 and `zeroize 1.9.2`.
The workspace checks also passed on both GitHub runs. This closure update
changes only the task record and checklist.
