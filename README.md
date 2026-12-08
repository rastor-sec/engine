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
  `not_used`/`not_imported`, or `unknown`, plus a human-facing state —
  `confirmed`, `probable`, `not_reachable` or `unknown` — and a confidence.
  A lodash CVE that only affects `_.template` scores 100 when you call
  `template` and 54 when you only use `_.get`. Same lockfile, different risk.
- **Honest coverage.** A scan that discovered no manifests, failed to parse a
  lockfile, skipped a file or could not resolve declared versions is reported
  as incomplete. Incomplete scans are never presented as "clean": the CLI exits
  3 unless `--allow-incomplete` is passed, and negative reachability
  conclusions degrade to `unknown`.
- **Prioritization security teams recognize.** CVSS v3.1, FIRST EPSS and the
  CISA KEV catalog are combined with production/development scope, directness
  and reachability evidence into a 0–100 priority. Every score ships with
  `priority_factors` and a human-readable `priority_explanation`.
- **A gate, not a report.** `.rastor.yml` policies, fingerprint suppressions
  with an expiry date, and baseline mode that gates only on findings introduced
  by the change. Exit code 1 means the policy blocked the scan; exit code 3
  means the inventory was incomplete and the result is not trustworthy.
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
- uses: rastor-sec/engine@v0.10.0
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

It covers 17 cases: symbol, module, import, not_used, not_imported, unknown and
clean. This is a conformance corpus for the evidence semantics, not a claim of
global detection accuracy. Results and limitations are in
[docs/BENCHMARK.md](docs/BENCHMARK.md).

## Coverage and clean scans

Rastor distinguishes "no findings" from "we could not look". Every report has a
`coverage` object with the manifests discovered/parsed/failed/skipped, the
source files inspected, and the reasons for any gap:

```json
{
  "coverage": {
    "complete": false,
    "inventory_complete": false,
    "reachability_complete": true,
    "manifests_discovered": 1,
    "manifests_failed": 0,
    "reasons": [
      "requirements.txt: 3 requirements have no pinned version and were not inventoried"
    ]
  }
}
```

`inventory_complete` requires at least one manifest, zero failures, zero skips
and zero reasons. `reachability_complete` requires zero source-analysis reasons.
Only when inventory coverage is complete does a zero-finding report mean the
repository is clean. The CLI writes the artifact and then exits 3 for an
incomplete inventory; `--allow-incomplete` turns that into a warning, and the
report still carries the reasons.

### Report contract

Every native `--format json` report starts with `schema_version` and
`engine_version`:

```json
{
  "schema_version": 1,
  "engine_version": "0.10.0",
  "inventory": { "coverage": { "complete": true, "inventory_complete": true } },
  "findings": []
}
```

`schema_version` identifies the JSON contract; additive fields do not bump it,
but a consumer should reject a newer schema it does not understand. The CLI
already refuses a newer schema for `--baseline` and `--compare`, and the API
stores both versions with the scan. The full exit-code contract is in
[docs/CI.md](docs/CI.md).

Unsupported ecosystems are a coverage gap, not a silent zero. Finding a
`Cargo.toml`, `pom.xml`, `build.gradle`, `composer.json`, `Gemfile`,
`*.csproj`, `pubspec.yaml` or a `setup.py`/`setup.cfg` that declares
dependencies adds an explicit reason and makes the inventory incomplete.

### Known limits

- Supported lockfiles: npm (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`),
  Go (`go.mod`/`go.sum`) and PyPI (`requirements*.txt`, `poetry.lock`,
  `uv.lock`, `Pipfile.lock`). Other ecosystems are reported, not inventoried.
- JS/TS symbol extraction is lexical, not a JavaScript parser. It produces
  `confirmed` only for a called symbol from a human-reviewed advisory; every
  other mapping is `probable`.
- Python imports and directness are inferred from source imports and
  `pyproject.toml`/`Pipfile`. Without them, `poetry.lock`, `uv.lock` and
  `Pipfile.lock` entries are reported as transitive. A `Pipfile.lock` entry
  without an `==` pin is reported as a coverage gap instead of being silently
  dropped.
- `go.mod` `replace`/`exclude` directives are not applied to the inventory.
- Dynamic imports with computed module names are reported as reachability
  coverage gaps; negative conclusions degrade to `unknown`. A literal
  `import('pkg')` marks the package dynamic: its namespace can reach any export,
  so a missing symbol never becomes `not_reachable`.
- Without a `package.json`, `yarn.lock` cannot distinguish direct from
  transitive packages (all are reported as transitive), and npm v1
  `package-lock.json` treats every top-level entry as direct. Provide
  `package.json` when exact directness matters.
- Local paths, git references and workspace protocols are not sent to OSV and
  are reported as unqueryable coverage reasons.
- `setup.py`/`setup.cfg` dependency declarations are not parsed; they are
  reported as unsupported when they contain `install_requires`-style keys.

## How the priority is computed

The score is deterministic and reproducible from the JSON report alone:

1. Severity sets the base: critical 95, high 80, medium 55, low 30, info 10,
   unknown 20.
2. Direct dependencies get +10%; development-only dependencies get −30%.
3. Reachability adjusts it: vulnerable symbol +15%, module/import evidence +5%,
   `not_used`/`not_imported` −40%, unknown +0%.
4. A known fix adds +5%.
5. CISA KEV floors the score at 95; EPSS ≥ 0.5 adds +15%.
6. The result is capped to 1–100.

Every factor appears in `priority_factors` and the sentence in
`priority_explanation`, so a reviewer can see why one finding outranks another.
Reachability is lexical evidence, not proof of execution: `confirmed` means the
affected symbol is called in the analyzed sources, not that an exploit path was
demonstrated.


## Status

Current release: **v0.10.0** (see [CHANGELOG.md](CHANGELOG.md)). Development is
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
| 16 | Inventory and reachability honesty: pnpm 9, coverage, explainable priority | done |
| 17 | Integration contract: schema/engine version, exit codes, shared OSV cache, open core | done |

CI integration (GitHub Action, baselines, SARIF, exit codes) is documented in
[docs/CI.md](docs/CI.md). Hosted deployments and the engine/SaaS boundary are in
[docs/SAAS.md](docs/SAAS.md) and [docs/OPEN-CORE.md](docs/OPEN-CORE.md).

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
  uv.lock, Pipfile/Pipfile.lock)) used by a golden test.

## JS/TS symbol-level reachability (stages 11-12)

The engine extracts, per npm package, which exported symbols the project
actually calls: ES module imports (named, default, namespace, dynamic),
CommonJS `require` forms (destructuring, namespace, member chains), re-exports
and TypeScript type-only imports (ignored, they are erased at runtime).

Those usages are correlated with a curated dataset of advisories and the
symbols they affect (`internal/vulnsymbols/data.json`):

- affected symbol called and the entry is human-reviewed ->
  `reachability: "symbol"`, state `confirmed`, `evidence.symbol` names it;
- affected symbol called but the entry is machine-assisted ->
  `reachability: "symbol"`, state `probable` (useful signal, not proof);
- package imported but no affected symbol called -> the absence is only
  reported as `not_used`/`not_reachable` when the entry is human-reviewed and
  source coverage is complete; otherwise the finding keeps weak import evidence
  and `evidence.symbol_absence_weak: true`;
- whole-module advisory on an imported package -> `reachability: "module"`,
  state `probable`;
- unknown advisories keep `reachability: "import"` when the package is imported,
  or `"unknown"` when no source analysis covered it. An import — or even a
  symbol reference — is not proof that the vulnerable function executes.

The dataset currently covers **28 advisories across 22 npm packages**; every
entry names the advisory it comes from and its review confidence. The report
exposes the counts as `stats.curated_advisories` and `stats.curated_packages`,
and [`docs/DATASET.md`](docs/DATASET.md) documents the curation rules. Extending
it is a data-only change, but assisted entries can never suppress a finding.

Example (same lockfile, different code):

| Project | CVE-2021-23337 (lodash `template`) | Priority |
|---|---|---|
| uses `_.template` | `reachability: symbol`, `symbol: template` | 100 |
| uses only `_.get` | `reachability: not_used`, `symbol_not_used: [template]` | 54 |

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

The API is **single-tenant and internal**. It uses one bearer token, has no
organization or role model, and any caller with the token can read any scan by
ID. Do not expose `rastor serve` directly to customers; run it behind your
control plane or one instance per tenant. See
[docs/SAAS.md](docs/SAAS.md).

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
| GET | `/healthz` | Liveness probe; returns `engine_version` and `report_schema_version` |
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
duplicating rows. The persisted scan keeps the full finding payload (including
`priority_factors`, `priority_explanation` and reachability state/confidence),
the inventory coverage and dependency scopes, and the SBOM dependency edges, so
`/sbom` returns the same graph as the CLI. `POST /v1/scans` returns
`schema_version`, `engine_version`, `complete`, `coverage` and `warnings` next
to `stats`, so an API client can distinguish a clean scan from an incomplete
one. Every `/v1` route requires `Authorization: Bearer <token>`.

### Shared OSV cache

Set `OSV_CACHE_DIR` to share public OSV lookups between workers; otherwise the
cache lives under `RASTOR_WORK_DIR/osv-cache`. `OSV_CACHE_TTL` controls
freshness. The cache contains only package URLs and public OSV responses, never
source code or tenant findings. Workers can mount it read-only. A cache that a
tenant can write is a trust boundary: an empty poisoned entry could hide a
finding, so let a trusted refresher own the volume or use one cache per tenant.

## Usage (current stage)

```bash
# Build
make build

# Inventory a repository and print a JSON report.
# Exits 3 when the inventory is incomplete; inspect coverage.reasons.
./bin/rastor scan --path /path/to/repo --format json

# Accept an incomplete inventory explicitly (for partial checkouts or demos).
./bin/rastor scan --path /path/to/repo --format json --allow-incomplete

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

## License and brand

The engine is released under the [MIT License](LICENSE). You can use it, modify
it, self-host it and build a commercial service on it. The MIT license does not
grant rights to the Rastor name or logo: see [TRADEMARK.md](TRADEMARK.md).

Rastor follows an open-core model. The engine in this repository is open and
useful on its own; the hosted control plane, multi-tenancy, billing, dashboard
and enterprise operations are separate. The boundary and the commitments are
documented in [docs/OPEN-CORE.md](docs/OPEN-CORE.md). The hosted deployment
checklist is in [docs/SAAS.md](docs/SAAS.md).
