# Rastro

[![CI](https://github.com/rastro/engine/actions/workflows/ci.yml/badge.svg)](https://github.com/rastro/engine/actions/workflows/ci.yml)
[![Release](https://github.com/rastro/engine/actions/workflows/release.yml/badge.svg)](https://github.com/rastro/engine/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A real, self-contained **software supply-chain analysis engine** for repositories
in npm, pnpm, yarn, Go and PyPI projects.

`rastro` inventories the dependencies of a repository, matches them against
the OSV vulnerability database, computes real CVSS v3.1 base scores, estimates
whether vulnerable code is actually reachable (symbol-level for Go and JS/TS),
enriches findings with EPSS and CISA KEV, and produces standard artifacts (JSON
reports, SARIF 2.1.0, CycloneDX 1.5 SBOMs). It runs as a CLI, as a local HTTP
service backed by PostgreSQL, and as a GitHub Action.

## Install

Prebuilt binaries are published on the releases page (Linux, macOS and Windows;
amd64 and arm64), together with checksums.

```bash
# From source
go install github.com/rastro/engine/cmd/rastro@latest

# Docker
docker run --rm -v "$PWD:/src" ghcr.io/rastro/engine:latest scan --path /src
```

Optional tools: `gitleaks` for secrets scanning and `govulncheck` for Go
symbol-level reachability. Both are detected automatically; when missing, the
scan continues with an explicit warning.

```bash
rastro scan --path . --format json --out report.json
rastro scan --path . --policy .rastro.yml --baseline main-report.json
```


## Status

Current release: **v0.1.0** (see [CHANGELOG.md](CHANGELOG.md)). Development is
organized in stages; each stage is a self-contained, tested increment. See
[docs/ROADMAP.md](docs/ROADMAP.md) for the current status and
[docs/RELEASE.md](docs/RELEASE.md) for the release process.

| Stage | Scope | Status |
|---|---|---|
| 0 | Repository scaffold, domain model, configuration, CLI skeleton | done |
| 1 | Manifest discovery and parsing (npm, pnpm, yarn, Go, PyPI), PURL, CycloneDX SBOM | done |
| 2 | OSV client with CVSS v3.1 scoring and vulnerability enrichment | done |
| 3 | Secrets scanning (Gitleaks) with redaction and rule metadata | done |
| 4 | Reachability analysis for vulnerable packages | done |
| 5 | Engine orchestration: parallel scanners, progress events, diffs | done |
| 6 | Persistence (PostgreSQL) and HTTP API | done |
| 7 | EPSS and KEV exploit intelligence | done |
| 8 | Policy engine: gates, suppressions, CI baseline | done |
| 9 | Dependency graph in SBOM (CycloneDX dependson) | done |
| 10 | govulncheck symbol-level reachability for Go | done |
| 11 | JS/TS symbol usage extraction | done |
| 12 | JS/TS symbol-level reachability (curated dataset) | done |
| 13 | Project infrastructure: license, CI, releases, Docker | done |
| 14 | GitHub Action and CI integration | done |
| 15 | Quality: CLI tests, fuzz targets, lockfile corpus | done |

CI integration (GitHub Action, baselines, SARIF, exit codes) is documented in
[docs/CI.md](docs/CI.md).

## Testing and quality

- `make test` runs 19 packages; `make race` runs them with the race detector.
- Coverage is gated at 75% in CI (measured 78.9% including the PostgreSQL
  integration tests); the core packages are between 67% and 94%.
- `cmd/rastro` has end-to-end CLI tests: JSON/CycloneDX output, invalid
  input, policy gate pass/fail, baseline mode and comma-separated excludes.
- Fuzz targets cover CVSS vectors, every lockfile parser and the JS/TS
  tokenizer; their seed corpus runs with the normal test suite.
- `internal/manifests/testdata` holds a realistic lockfile corpus (npm v3,
  pnpm v9, yarn v1, Go and PyPI) used by a golden test.

## JS/TS symbol-level reachability (stages 11-12)

The engine extracts, per npm package, which exported symbols the project
actually uses: ES module imports (named, default, namespace, dynamic),
CommonJS `require` forms (destructuring, namespace, member chains), re-exports
and TypeScript type-only imports (ignored, they are erased at runtime).

Those usages are correlated with a curated dataset of advisories and the
symbols they affect (`internal/vulnsymbols/data.json`):

- affected symbol used -> `reachable: true`, `evidence.symbol` names it;
- package imported but no affected symbol used -> `reachable: false` and the
  priority is down-weighted;
- unknown advisories keep the import-level reachability, so the engine never
  claims "not reachable" without evidence.

The dataset is intentionally small and conservative; every entry names the
advisory it comes from. Extending it is a data-only change.

Example (same lockfile, different code):

| Project | CVE-2021-23337 (lodash `template`) | Priority |
|---|---|---|
| uses `_.template` | reachable, `symbol: template` | 100 |
| uses only `_.get` | not reachable, `symbol_not_used: [template]` | 66 |

## Symbol-level reachability for Go (stage 10)

When the `govulncheck` binary is installed (`GOVULNCHECK_PATH`, or `govulncheck`
on `PATH`) and the scanned directory is a Go module, the engine runs it
alongside the other scanners. Findings whose vulnerable symbol is actually
called are marked:

```json
{
  "reachable": true,
  "evidence": {
    "symbol_reachable": true,
    "symbol": "ParseAcceptLanguage",
    "call_path": "main -> ParseAcceptLanguage"
  }
}
```

Module-level hits (the module is imported but the vulnerable function is not
called) are intentionally ignored. The scan stays green when the tool is
missing: it degrades to an explicit warning, exactly like secrets scanning.
`--no-govulncheck` disables the stage.

Known limitation: govulncheck findings for the Go standard library are not part
of the dependency inventory yet and are therefore not reported.

## SBOM dependency graph (stage 9)

The CycloneDX output now carries a real graph: every component has a
`bom-ref` (its PURL), the application root is `urn:rastro:application`,
and `dependencies` lists each node with its `dependsOn` children. Edges are
reconstructed from lockfiles (package-lock v1/v2/v3, pnpm, yarn v1) and only
emitted when both ends are inventoried, so the graph has no dangling
references.

## Policies and CI gates (stage 8)

Policies turn a scan into a merge gate. Findings are accepted only with a
reason and an optional expiry; an expired suppression stops working.

```yaml
# .rastro.yml
version: 1
fail_on: [critical]            # always block these severities
fail_on_reachable: [high]      # block these only when the code is reachable
ignore:
  - fingerprint: "210491f4..." # from the findings output
    reason: "Accepted risk, tracked in JIRA-123"
    expires_at: "2027-01-31"
```

```bash
# Gate a change: exit code 1 when the policy blocks the scan.
rastro scan --path . --policy .rastro.yml --out report.json

# PR mode: only findings introduced since the baseline can fail the gate.
rastro scan --path . --policy .rastro.yml --baseline main-report.json
```

The JSON report gains a `policy` object with `passed`, `blocking`, `ignored`
and `expired` (suppressions whose expiry date passed and no longer hide the
finding). `--compare` and `--baseline` both use the fingerprint-based diff.

## HTTP API (stage 6)

The engine can run as a self-hosted service. It requires PostgreSQL and
self-migrates on startup.

```bash
# Environment
RASTRO_DATABASE_URL=postgres://user:pass@localhost:5432/appsec_engine?sslmode=disable
RASTRO_API_ADDR=:8080
RASTRO_API_TOKEN=optional-bearer-token

rastro serve
```

| Method | Path | Description |
|---|---|---|
| GET | `/healthz` | Liveness probe |
| POST | `/v1/scans` | Run a scan synchronously (`{"path": "...", "excludes": [...]}`) and persist it |
| GET | `/v1/scans?target=&limit=` | List stored scans |
| GET | `/v1/scans/{id}` | Scan summary |
| GET | `/v1/scans/{id}/findings` | Findings captured by the scan |
| GET | `/v1/scans/{id}/dependencies` | Inventory captured by the scan |
| GET | `/v1/scans/{id}/sbom` | CycloneDX 1.5 SBOM of the scan |
| GET | `/v1/scans/{id}/sarif` | SARIF 2.1.0 report of the scan |
| GET | `/v1/scans/{id}/diff?against={id}` | New / resolved / persistent findings between two scans |
| GET | `/v1/findings?target=&severity=&source=` | Stored findings for a target |

Findings are deduplicated per target by fingerprint (`first_seen_at` /
`last_seen_at` are maintained), so repeated scans converge instead of
duplicating rows. When `RASTRO_API_TOKEN` is set, every `/v1` route requires
`Authorization: Bearer <token>`.

## Usage (current stage)

```bash
# Build
make build

# Inventory a repository and print a JSON report
./bin/rastro scan --path /path/to/repo --format json

# Produce a CycloneDX 1.5 SBOM
./bin/rastro scan --path /path/to/repo --format cyclonedx --out sbom.json
```

## Development

```bash
make test      # unit tests
make vet       # go vet
make fmt       # gofmt
```

## Design principles

- **Evidence over claims**: every finding carries its source, tool version and
  reproducible evidence; nothing is synthesized.
- **Deterministic fingerprints**: findings are deduplicated across scans by a
  stable fingerprint derived from the finding's identity, not its ordinal.
- **Fail loudly**: scanner errors are surfaced as such, never converted into an
  empty result.
- **Standard artifacts**: CycloneDX for inventory, JSON/SARIF for findings.
- **No network access for parsing**: manifest parsing and CVSS scoring are pure,
  deterministic, offline computations.
