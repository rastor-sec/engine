# Rastor

[![CI](https://github.com/rastor-sec/engine/actions/workflows/ci.yml/badge.svg)](https://github.com/rastor-sec/engine/actions/workflows/ci.yml)
[![Release](https://github.com/rastor-sec/engine/actions/workflows/release.yml/badge.svg)](https://github.com/rastor-sec/engine/actions/workflows/release.yml)
[![Go version](https://img.shields.io/github/go-mod/go-version/rastor-sec/engine)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**The safe path through your supply chain.**

Rastor is a self-contained software supply-chain analysis engine for npm, pnpm,
yarn, Go and PyPI projects. It finds the vulnerabilities that actually matter:
it matches dependencies against OSV with real CVSS v3.1 scores, records
reachability evidence (symbol, module, import or unknown), enriches findings
with EPSS and CISA KEV, and turns all of it into standard artifacts — JSON,
SARIF 2.1.0 and CycloneDX 1.5 SBOMs with a real dependency graph.

## Why Rastor

- **Evidence, not a boolean.** Every SCA finding carries a `reachability` level:
  `symbol` (the affected function is used), `module` (the advisory affects the
  whole package and it is imported), `import` (only the import was observed),
  `not_used`/`not_imported`, or `unknown`. A lodash CVE that only affects
  `_.template` scores 100 when you call `template` and 66 when you only use
  `_.get`. Same lockfile, different risk.
- **Prioritization security teams recognize.** CVSS v3.1, FIRST EPSS and the
  CISA KEV catalog are combined with directness and reachability evidence into a
  0–100 priority.
- **A gate, not a report.** `.rastor.yml` policies, fingerprint suppressions
  with an expiry date, and baseline mode that gates only on findings introduced
  by the change. Exit code 1 when the policy blocks the scan.
- **Auditable by design.** Only package coordinates and CVE identifiers leave
  the machine. Secret values are never stored: findings keep the rule, file and
  line. The engine is MIT licensed and every claim above has a test.

## Quick start

```bash
# CLI
go install github.com/rastor-sec/engine/cmd/rastor@latest
rastor scan --path . --format json --out report.json

# Docker
docker run --rm -v "$PWD:/src" ghcr.io/rastor-sec/engine:latest scan --path /src
```

```yaml
# GitHub Action
- uses: rastor-sec/engine@v0.9.0
  with:
    policy: .rastor.yml
    upload-sarif: 'true'
```

Optional tools: `gitleaks` for secrets scanning and `govulncheck` for Go
symbol-level reachability. Both are detected automatically; when missing, the
scan continues with an explicit warning. The GitHub Action installs pinned
versions of both by default (`install-tools: 'false'` opts out); the CLI leaves
them to the user.

## Benchmark

A reproducible reachability conformance corpus runs offline against recorded OSV
data and is enforced in CI:

```bash
make bench
```

It covers symbol, module, import, not_used, not_imported, unknown and clean cases.
Current results and limitations are in [docs/BENCHMARK.md](docs/BENCHMARK.md).


## Status

Current release: **v0.9.0** (see [CHANGELOG.md](CHANGELOG.md)). Development is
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
- `cmd/rastor` has end-to-end CLI tests: JSON/CycloneDX output, invalid
  input, policy gate pass/fail, baseline mode and comma-separated excludes.
- Fuzz targets cover CVSS vectors, every lockfile parser and the JS/TS
  tokenizer; their seed corpus runs with the normal test suite.
- `internal/manifests/testdata` holds a realistic lockfile corpus (npm v3,
  pnpm v9, yarn v1 and Berry, Go, and PyPI (requirements.txt, poetry.lock,
  uv.lock, Pipfile.lock)) used by a golden test.

## JS/TS symbol-level reachability (stages 11-12)

The engine extracts, per npm package, which exported symbols the project
actually calls: ES module imports (named, default, namespace, dynamic),
CommonJS `require` forms (destructuring, namespace, member chains), re-exports
and TypeScript type-only imports (ignored, they are erased at runtime).

Those usages are correlated with a curated dataset of advisories and the
symbols they affect (`internal/vulnsymbols/data.json`):

- affected symbol called -> `reachability: "symbol"`, `evidence.symbol` names it;
- package imported but no affected symbol called (including import-only or a
  reference without a call) -> `reachability: "not_used"`,
  `reachable: false`, and the priority is down-weighted;
- whole-module advisory on an imported package -> `reachability: "module"`;
- unknown advisories keep `reachability: "import"` when the package is imported,
  or `"unknown"` when no source analysis covered it, so the engine never claims
  "not reachable" without evidence.

The dataset currently covers **28 advisories across 22 npm packages**; every
entry names the advisory it comes from. The report exposes the counts as
`stats.curated_advisories` and `stats.curated_packages`, and
[`docs/DATASET.md`](docs/DATASET.md) documents the curation rules. Extending it is
a data-only change.

Example (same lockfile, different code):

| Project | CVE-2021-23337 (lodash `template`) | Priority |
|---|---|---|
| uses `_.template` | `reachability: symbol`, `symbol: template` | 100 |
| uses only `_.get` | `reachability: not_used`, `symbol_not_used: [template]` | 66 |

## Symbol-level reachability for Go (stage 10)

When the `govulncheck` binary is installed (`GOVULNCHECK_PATH`, or `govulncheck`
on `PATH`) and the scanned directory is a Go module (`go.mod`) or workspace
(`go.work`), the engine runs it alongside the other scanners. Findings whose
vulnerable symbol is actually called are marked:

```json
{
  "reachability": "symbol",
  "reachable": true,
  "evidence": {
    "symbol_reachable": true,
    "symbol": "ParseAcceptLanguage",
    "call_path": "main -> ParseAcceptLanguage"
  }
}
```

Module-level hits (the module is imported but the vulnerable function is not
called) are recorded as `reachability: "module"`, not as symbol evidence. The
scan stays green when the tool is missing: it degrades to an explicit warning,
exactly like secrets scanning. `--no-govulncheck` disables the stage; findings
then keep their import-level evidence.

Findings for the Go standard library are not dropped anymore: when govulncheck
reports them, they appear as findings of their own (`package.name: "stdlib"`,
`tool_version: "govulncheck"`) with the call path as evidence. Their severity
comes from the advisory's CVSS vector and is left empty when the advisory omits
one, so the engine never invents a score.

## SBOM dependency graph (stage 9)

The CycloneDX output now carries a real graph: every component has a
`bom-ref` (its PURL), the application root is `urn:rastor:application`,
and `dependencies` lists each node with its `dependsOn` children. Edges are
reconstructed from lockfiles (package-lock v1/v2/v3, pnpm, yarn v1 and Berry)
and only
emitted when both ends are inventoried, so the graph has no dangling
references.

## Policies and CI gates (stage 8)

Policies turn a scan into a merge gate. Findings are accepted only with a
reason and an optional expiry; an expired suppression stops working.

```yaml
# .rastor.yml
version: 1
fail_on: [critical]            # always block these severities
fail_on_reachable: [high]      # block these only with reachability evidence
reachable_evidence: module     # symbol, module (default) or import
ignore:
  - fingerprint: "210491f4..." # from the findings output
    reason: "Accepted risk, tracked in JIRA-123"
    expires_at: "2027-01-31"
```

```bash
# Gate a change: exit code 1 when the policy blocks the scan.
rastor scan --path . --policy .rastor.yml --out report.json

# PR mode: only findings introduced since the baseline can fail the gate.
rastor scan --path . --policy .rastor.yml --baseline main-report.json
```

The JSON report gains a `policy` object with `passed`, `blocking`, `ignored`
and `expired` (suppressions whose expiry date passed and no longer hide the
finding). `--compare` and `--baseline` both use the fingerprint-based diff.

## HTTP API (stage 6)

The engine can run as a self-hosted service. It requires PostgreSQL and
self-migrates on startup. The API fails closed: a token is mandatory unless
`RASTOR_API_INSECURE=true` is set for local development.

```bash
# Environment
RASTOR_DATABASE_URL=postgres://user:pass@localhost:5432/appsec_engine?sslmode=disable
RASTOR_API_ADDR=:8080
RASTOR_API_TOKEN=change-me                 # required
RASTOR_SCAN_ROOT=/srv/repos                # default: current directory
RASTOR_API_RATE_LIMIT=60                   # requests/minute/IP; 0 disables

rastor serve
```

The API only scans paths that resolve inside `RASTOR_SCAN_ROOT` (symlinks
included), and rate-limits each client IP. `/healthz` is public.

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
duplicating rows. The persisted scan keeps the reachability evidence per finding
and in the summary, plus the SBOM dependency edges, so `/sbom` returns the same
graph as the CLI. Every `/v1` route requires `Authorization: Bearer <token>`.

## Usage (current stage)

```bash
# Build
make build

# Inventory a repository and print a JSON report
./bin/rastor scan --path /path/to/repo --format json

# Produce a CycloneDX 1.5 SBOM
./bin/rastor scan --path /path/to/repo --format cyclonedx --out sbom.json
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
