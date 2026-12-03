# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
semantic versioning.

## [0.1.0] - 2026-12-03

First public release: a supply-chain analysis engine with symbol-level
reachability, exploit intelligence and CI policy gates.

### Engine

- Dependency inventory for npm, pnpm, yarn, Go and PyPI, with PURLs, CycloneDX
  1.5 SBOMs (dependency graph included) and exclusion support.
- OSV vulnerability matching through the two-step API (batch identifiers plus
  per-vulnerability details), with retries and a TTL cache.
- Real CVSS v3.1 base-score calculation, CVE/GHSA normalization and
  deterministic fingerprints.
- Secrets scanning through Gitleaks with structural redaction: secret values are
  never decoded or persisted.
- Reachability analysis: import-level for npm, Python and Go; symbol-level for
  Go through `govulncheck` (vulnerable symbol plus call path) and for JS/TS
  through a curated advisory-to-symbol dataset.
- Exploit intelligence: FIRST EPSS scores and the CISA KEV catalog, cached and
  applied to finding priority.
- SARIF 2.1.0 output and fingerprint-based diffs between scans.

### Policy and CI

- `.rastro.yml` policies: severity gates, reachable-only gates and fingerprint
  suppressions with a mandatory reason and an optional expiry date.
- Baseline (PR) mode: only findings introduced since a previous report can fail
  the gate; exit code 1 when the policy blocks the scan.
- GitHub Action with install, scan and SARIF upload steps; documentated baseline
  workflow in `docs/CI.md`.

### Platform

- PostgreSQL persistence with an embedded schema, fingerprint deduplication and
  first/last-seen tracking.
- HTTP API: scans (create/list/get), findings, dependencies, SBOM, SARIF and
  diffs, with optional bearer-token authentication.

### Distribution and quality

- Prebuilt binaries for Linux, macOS and Windows (amd64/arm64) with checksums,
  a distroless Docker image and a reproducible release workflow.
- 19 test packages, 78.9% statement coverage with PostgreSQL integration tests,
  fuzz targets for every parser and a realistic lockfile corpus.
- CI enforces formatting, vet, the race detector, a 75% coverage gate and a
  Docker smoke test.

[0.1.0]: https://github.com/rastro-sec/engine/releases/tag/v0.1.0
