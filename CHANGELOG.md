# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
semantic versioning.

## [0.10.2] - 2026-12-09

### Fixed

- `fix_version` now selects the `fixed` event that belongs to the installed
  release line instead of the first one in the advisory. Advisories that cover
  several major versions (for example `immutable` 4.x and 5.x) previously
  suggested a downgrade (`5.1.4` → `4.3.8`); they now suggest the correct
  upgrade (`5.1.4` → `5.1.5`). The OSV cache schema was bumped to invalidate
  entries that predate the affected ranges.
- `govulncheck` discovers every `go.mod` below the scan root and analyzes each
  module separately. In monorepos (`backend/go.mod`, `services/api/go.mod`)
  `v0.10.1` silently skipped symbol analysis while still reporting complete
  reachability. A module that fails to analyze now adds a warning and a
  reachability coverage reason.
- govulncheck findings are merged per advisory and module, so a module-level
  hit no longer hides a later symbol trace for the same vulnerability. Findings
  added from govulncheck now carry the module version (`stdlib v1.27.0`) and the
  correct PURL.
- Advisories without CVSS are reported with severity `unknown` instead of an
  empty value, and SARIF maps `unknown` to `warning` so consumers do not hide
  it as a note.

## [0.10.1] - 2026-12-08

### Fixed

- The GitHub composite Action authenticates the `latest` release lookup with
  `github.token`, so runners no longer fail with HTTP 403 when the
  unauthenticated GitHub API rate limit is reached.
- The composite Action uses the Node 24 `setup-go` action, removing the
  Node.js 20 deprecation warning.

## [0.10.0] - 2026-12-08

### Added

- Report contract: every native JSON report starts with `schema_version` and
  `engine_version`. The CLI rejects a newer schema for `--baseline` and
  `--compare`, and the API/store persist both fields with the scan.
  `engine_version` falls back to the module build info for `go install` and is
  `dev` for untagged local builds.
- Inventory coverage: every report records manifests discovered/parsed/failed/
  skipped, unresolved declarations, unsupported ecosystems and source coverage.
  An incomplete inventory is never reported as clean; the CLI exits 3 unless
  `--allow-incomplete` is passed.
- Reachability states (`confirmed`, `probable`, `not_reachable`, `unknown`) and
  confidence. Negative conclusions require complete source coverage; dynamic
  imports with computed module names are reported as coverage gaps, and a
  literal `import('pkg')` keeps symbol absence `probable` because the namespace
  can reach any export.
- Explainable priority: every finding carries `priority_factors` and a
  human-readable `priority_explanation`, including production/development scope,
  directness, reachability, fix availability, KEV and EPSS.
- The API and persisted scans return coverage, reachability states, dependency
  scopes and the full finding payload.
- `OSV_CACHE_DIR` supports a shared, read-only OSV cache between workers. Cache
  entries are written atomically and remain advisory; a corrupt or missing entry
  is a miss, never a false clean result.
- `docs/SAAS.md` documents the hosted deployment boundary, sandbox requirements
  and a pilot checklist. `docs/OPEN-CORE.md` and `TRADEMARK.md` define the
  open-core and brand policy.

### Changed

- CLI exit codes are now part of the contract: 0 success, 1 policy gate, 2
  usage, 3 incomplete inventory, 4 runtime failure. Incomplete coverage takes
  precedence over a policy failure.
- `POST /v1/scans` returns `complete`, `schema_version` and `engine_version` in
  addition to `stats`, `coverage` and `warnings`. `/healthz` exposes the deployed
  engine version and report schema for rollout checks.
- The API is explicitly documented as single-tenant and internal: one bearer
  token, no organization scoping, synchronous scans. It must not be exposed
  directly to customers.
- The engine remains MIT licensed; the trademark policy clarifies that the MIT
  license does not grant rights to the Rastor name or logo.

### Fixed

- pnpm 9+ lockfiles (keys without a leading `/`) are parsed as YAML, including
  importers, packages, snapshots, peer suffixes, scopes and dependency edges.
  The previous lexical parser found zero dependencies and could produce a false
  clean report.
- Directness for `package-lock.json` falls back to the root/workspace
  declarations in the lockfile when `package.json` is absent, so hoisted
  transitive packages are no longer marked direct.
- Python: PEP 503 name normalization, `Pipfile`/`Pipfile.lock` directness,
  poetry groups and PEP 621 extras/markers; unpinned `Pipfile.lock` entries are
  reported instead of silently skipped.
- Go: govulncheck hits are matched to the same module before being treated as
  duplicates, so a shared CVE alias cannot hide a finding in another module.
- OSV: batch cardinality, empty/withdrawn IDs and detail ID mismatches fail
  loudly instead of producing an empty (apparently clean) result.
- A repository with no supported manifests now records an explicit coverage
  reason instead of only setting `inventory_complete: false`.
- The OSV file cache writes through a temporary file and rename, so concurrent
  workers cannot observe partial JSON in a shared cache.
- `engine_version` is identical in the release archives and the Docker image;
  a leading `v` from the release tag is stripped.

## [0.9.0] - 2026-12-03

### Added

- Yarn Berry lockfiles (v2+): `version:` fields and `name@npm:` specifiers are
  parsed, so yarn.lock works from v1 through v4.
- Python lockfiles: `poetry.lock`, `uv.lock` and `Pipfile.lock` are inventoried.
- `pyproject.toml` direct-dependency classification (PEP 621 and poetry
  sections) decides which locked Python packages are direct.
- Monorepo/workspace awareness: a root lockfile takes direct dependencies from
  every `package.json` in its subtree, and a nested lockfile only from its own
  subtree.

### Changed

- The landing and README now state the real lockfile coverage, including its
  limits.

## [0.8.0] - 2026-12-03

### Added

- govulncheck findings with no matching SCA record — the Go standard library and
  modules outside the inventory — are no longer dropped. They become findings of
  their own (`package.name: "stdlib"`, `tool_version: "govulncheck"`) with the
  call path as evidence.
- A `go.work` file now enables govulncheck, so Go workspaces are covered.
- The govulncheck parser extracts the advisory CVSS vector and score. When the
  advisory omits one, the finding keeps an empty severity instead of inventing
  a score.

### Fixed

- `stats.reachable_findings` is recounted after symbol evidence, so govulncheck
  confirmations and stdlib findings are counted correctly.

## [0.7.0] - 2026-12-03

### Changed (breaking)

- JS/TS symbol evidence now requires a call. Importing a symbol, aliasing it or
  taking a member reference without invoking it is no longer `symbol`; those
  findings stay `not_used` when a curated advisory matches. Namespace and
  default-export member calls (`ns.member()`, `_.template()`) still count.
- Optional-call syntax (`ns?.member()`, `ns.member?.()`) is recognized.

### Added

- The conformance benchmark grows to 17 cases with an import-only lodash case
  proving that `import { template }` alone never produces symbol evidence.

## [0.6.0] - 2026-12-03

### Added

- The curated vulnerable-symbol dataset now covers **28 advisories across 22 npm
  packages**, including qs, json5, ejs, node-fetch, semver, tar, tough-cookie,
  follow-redirects, path-to-regexp, body-parser, cookie, send, serve-static,
  micromatch, braces and ws.
- `rastor dataset` prints the coverage and the symbol mapping per advisory.
- JSON reports expose `stats.curated_advisories` and `stats.curated_packages`.
- The conformance benchmark grows from 12 to 16 cases, including symbol and
  not-used checks for the new qs, json5 and ejs entries.

### Changed

- Symbol entries were added only where the advisory identifies the affected
  symbol; the rest stay module-wide, so coverage grows without guessing.
- The held-out benchmark case now uses an express advisory outside the dataset,
  keeping the fallback path honest after node-fetch became curated.

## [0.5.0] - 2026-12-03

### Security

- The HTTP API now fails closed: `RASTOR_API_TOKEN` is required, and the server
  refuses to start without it. `RASTOR_API_INSECURE=true` is an explicit
  local-development escape hatch.
- Scan requests are restricted to `RASTOR_SCAN_ROOT` (default: the current
  directory). Absolute paths, relative traversal and symlinks that resolve
  outside the root are rejected.
- The API rate-limits each client IP (60 requests/minute by default;
  `RASTOR_API_RATE_LIMIT=0` disables it) and compares bearer tokens in constant
  time. API responses set `nosniff` and `no-store`.

### Added

- Persisted scans keep the reachability evidence per finding and the
  `reachability` summary map; the API returns both.
- Persisted scans keep the SBOM dependency edges, so `/v1/scans/{id}/sbom`
  returns the same graph as the CLI.

### Fixed

- Schema migrations take a PostgreSQL advisory lock, so concurrent API/CLI/test
  starts no longer race on `CREATE TABLE`.

### Breaking

- API scans outside the configured root are rejected.
- A token is mandatory unless `RASTOR_API_INSECURE=true` is set.

## [0.4.0] - 2026-12-03

### Added

- The GitHub Action installs pinned Gitleaks v8.30.1 and govulncheck v1.10.0
  through `go install` with Go 1.27, so secrets and Go symbol reachability work
  out of the box. The Go checksum database verifies the modules.

### Changed

- `install-tools: 'true'` is the Action default; set it to `'false'` for an
  SCA-only job.
- The Action accepts `gitleaks-version` and `govulncheck-version` for pinning.
- The Docker image remains SCA-only; it does not bundle the external tools.

## [0.3.0] - 2026-12-03

### Added

- Every SCA finding now carries a `reachability` evidence level: `symbol`,
  `module`, `import`, `not_used`, `not_imported` or `unknown`. The level is
  exposed in JSON, SARIF properties and `stats.reachability`.
- Policies accept `reachable_evidence: symbol | module | import`. The default is
  `module`: symbol- and module-level evidence can block, import-only evidence is
  opt-in.
- Go module-level govulncheck hits are recorded as `module` evidence instead of
  being discarded.

### Changed (breaking)

- `fail_on_reachable` no longer treats an import as sufficient by default. Set
  `reachable_evidence: import` to restore the previous behavior.
- Priorities are evidence-aware: symbol +15%, module +10%, import +5%, negative
  evidence -25%. The 100/66 lodash example is unchanged.
- JS/TS advisories outside the curated dataset stay at `import`, not
  `reachable: true` with symbol semantics.

## [0.2.1] - 2026-12-03

### Fixed

- Gitleaks now runs with `--redact=100`, and its report and generated config live
  in a private 0700 directory that is removed after parsing. Secret values no
  longer pass through a shared work directory.
- The GitHub Action uploads SARIF even when the policy gate fails
  (`if: always()`), so a blocked pull request still gets code-scanning results.
- The Action description no longer implies that Gitleaks and govulncheck are
  bundled; both remain optional and are auto-detected from `PATH`.

## [0.2.0] - 2026-12-03

The engine is now **Rastor**. Every public identifier moved in this release; it
is a breaking change for existing installations.

### Changed (breaking)

- Go module path `github.com/rastro-sec/engine` → `github.com/rastor-sec/engine`.
- CLI binary `rastro` → `rastor`. Install with
  `go install github.com/rastor-sec/engine/cmd/rastor@latest`.
- Docker image and GitHub Action moved to `ghcr.io/rastor-sec/engine` and
  `rastor-sec/engine`.
- Policy file `.rastro.yml` → `.rastor.yml`.
- Environment variables `RASTRO_*` → `RASTOR_*`.
- SARIF driver `rastro` and fingerprints `rastro/v1` → `rastor` and `rastor/v1`;
  existing baselines must be regenerated.
- CycloneDX vendor, tool name and root `bom-ref` now use Rastor.

### Added

- `docs/release-notes/v0.2.0.md` with the rename and migration notes.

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

- `.rastor.yml` policies: severity gates, reachable-only gates and fingerprint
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

[0.10.2]: https://github.com/rastor-sec/engine/releases/tag/v0.10.2
[0.10.1]: https://github.com/rastor-sec/engine/releases/tag/v0.10.1
[0.10.0]: https://github.com/rastor-sec/engine/releases/tag/v0.10.0
[0.9.0]: https://github.com/rastor-sec/engine/releases/tag/v0.9.0
[0.8.0]: https://github.com/rastor-sec/engine/releases/tag/v0.8.0
[0.7.0]: https://github.com/rastor-sec/engine/releases/tag/v0.7.0
[0.6.0]: https://github.com/rastor-sec/engine/releases/tag/v0.6.0
[0.5.0]: https://github.com/rastor-sec/engine/releases/tag/v0.5.0
[0.4.0]: https://github.com/rastor-sec/engine/releases/tag/v0.4.0
[0.3.0]: https://github.com/rastor-sec/engine/releases/tag/v0.3.0
[0.2.1]: https://github.com/rastor-sec/engine/releases/tag/v0.2.1
[0.2.0]: https://github.com/rastor-sec/engine/releases/tag/v0.2.0
[0.1.0]: https://github.com/rastor-sec/engine/releases/tag/v0.1.0
