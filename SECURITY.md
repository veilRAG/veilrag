# Security Policy

VeilRAG is a local, offline scanner for personal identifiers and secrets. We
welcome private reports of security vulnerabilities affecting this repository
and its crates (`veilrag-core`, `veilrag-extract` and `veilrag-cli`).

## Reporting a vulnerability

Report vulnerabilities privately through GitHub Private Vulnerability Reporting:

<https://github.com/veilRAG/veilrag/security/advisories/new>

GitHub Private Vulnerability Reporting is enabled for this repository. Do not
open a public issue, discussion or pull request for a suspected vulnerability.
This is the only private reporting channel listed by this policy.

## What to include

Provide enough detail to reproduce and assess the issue:

- A description of the vulnerability and its potential impact.
- The affected crate, version or commit, and operating system.
- Minimal reproduction steps using synthetic data only.
- Any suggested mitigation or fix, if you have one.

Use synthetic data only in reports, attachments, logs and proof-of-concept
inputs. Do not include real personal data (including real identifiers, contact
details or documents), live credentials, API keys, production data or other
secrets. Replace sensitive values with artificial examples before submitting.

## Scope

Reports may cover vulnerabilities in the code in this repository, including:

- Disclosure of raw identifiers, scanned text, file names or scanned paths in
  output, warnings, debug output or logs.
- Bypasses of scan coverage, input limits, traversal limits or the documented
  exit-code contract.
- Crashes, panics, unbounded resource use or other failures when processing
  untrusted input.
- Weaknesses in the repository's supply-chain or release checks.

## Disclosure

Please allow maintainers to assess and address the report before disclosing it
publicly. Coordinate any public disclosure through the private advisory
thread.
