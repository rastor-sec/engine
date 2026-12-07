# Roadmap

Staged delivery. Each stage lands as one commit with tests and can be used
independently.

## Stage 0 — Foundation (done)

- Repository scaffold, module, Makefile, CI-friendly tooling.
- Domain model (`model`), configuration (`config`).
- CLI skeleton with `version` and `scan` commands.

## Stage 1 — Inventory (done)

- Manifest discovery for npm (`package-lock.json`, `pnpm-lock.yaml`,
  `yarn.lock`), Go (`go.mod`, `go.sum`) and PyPI (`requirements*.txt`), with
  tool-cache exclusions and user-provided exclude prefixes.
- Dependency extraction with direct/transitive classification (authoritative
  `package.json` declarations when present).
- PURL generation and deterministic CycloneDX 1.5 SBOM writer.
- JSON inventory report and CLI `scan` command (`--format`, `--out`,
  `--exclude`, `--quiet`).

## Stage 2 — Vulnerability matching (done)

- OSV client with the real two-step protocol: `querybatch` returns identifiers,
  `/v1/vulns/{id}` returns details (fetched concurrently, deduplicated).
- CVSS v3.1 parser and base-score calculator, verified against official vectors.
- Findings normalized with CVE/GHSA aliases, fixed versions, CVSS scores and a
  deterministic fingerprint; a failed lookup fails the scan (never "clean").
- File cache for package results and vulnerability details (TTL-based).

## Stage 3 — Secrets (done)

- Gitleaks runner with timeout, version detection and report cleanup.
- Findings normalized with redacted evidence (rule, file, line); secret values
  are never decoded into the model nor persisted in artifacts.
- Rule-based severity (private keys critical, other secrets high) and stable
  fingerprints; a missing binary degrades to an explicit warning.

## Stage 4 — Reachability (done)

- Import analysis for npm (require/import), Python and Go sources with bounded
  file scanning; vendor/cache directories are skipped.
- Reachable/unreachable/unknown semantics: a package is only marked unreachable
  when the language's sources were actually inspected.
- Priority refined: direct +10%, reachable +15%, unreachable -25% (0-100).

## Stage 5 — Engine orchestration (done)

- Inventory first, then SCA, secrets and reachability run concurrently.
- Progress events: inventory, sca, secrets, reachability, done.
- Deterministic diffs by fingerprint (new / resolved / persistent); the CLI
  compares against a previous JSON report with `--compare`.
- SARIF 2.1.0 output with levels, fingerprints, locations and properties.

## Stage 6 — Persistence and API (done)

- PostgreSQL schema (scans, inventories, findings, scan findings) applied by the
  embedded migrator on startup.
- Findings deduplicated per target by fingerprint; first/last-seen timestamps
  are maintained across scans.
- HTTP API: scans (create/list/get), findings, dependencies, SBOM, SARIF and
  diffs between stored scans; optional bearer-token authentication.
- Integration tests against a real PostgreSQL instance.

## Stage 7 — Exploit intelligence (done)

- FIRST EPSS client with chunked queries, per-CVE caching and graceful
  degradation (a failing feed warns, never fails the scan).
- CISA KEV feed loader with 24h cache; verified live with 1,810 entries.
- Findings annotated with `epss` and `kev`; priorities escalate KEV hits to at
  least 95 and EPSS ≥ 0.5 by 15%.
- `--no-threat-intel` disables enrichment.

## Stage 8 — Policy engine (done)

- `.rastor.yml` with `fail_on`, `fail_on_reachable` and fingerprint
  suppressions (reason required, optional expiry; expired rules stop hiding).
- `--policy` exits 1 on blocking findings; `--baseline` gates only on findings
  new since a previous report (PR mode).
- Policy outcome embedded in the JSON report.

## Stage 9 — SBOM dependency graph (done)

- Inventory edges (dependent -> dependency by PURL) reconstructed from
  package-lock v1/v2/v3, pnpm and yarn v1 lockfiles.
- Edges normalized to inventoried packages, deduplicated and sorted.
- CycloneDX emits `bom-ref` per component, the root application node and the
  full `dependencies` graph; verified on a real 118-package lockfile
  (105 edges, 0 dangling references).

## Stage 10 — Symbol-level reachability (done)

- govulncheck runner parses the tool's concatenated JSON stream and extracts
  symbol findings with the vulnerable symbol and the call path.
- Go findings confirmed by govulncheck become `reachable: true` with
  `symbol`/`call_path` evidence and an escalated priority.
- govulncheck exit code 3 (vulnerabilities found) is a successful scan, and the
  callee-first trace order is handled correctly.
- Exclusions are honored by every scanner through a shared path filter, and
  Gitleaks artifacts are written to the engine work dir so read-only sources
  work.
- OSV records that alias the same CVE (GHSA + GO) are merged into one finding.
- Verified live on a Go module with a reachable dependency vulnerability:
  CVE-2022-32149 -> `ParseAcceptLanguage`, priority 100.

Known limitation: govulncheck findings for the Go standard library are not part
of the dependency inventory yet and are therefore not reported.

## Stage 11 — JS/TS symbol usage (done)

- Lexer-based extraction for ES modules, CommonJS, TypeScript and JSX.
- Per-package used-symbol sets with `--exclude` and `node_modules` honored.
- Type-only imports are ignored (erased at runtime); strings and comments are
  never parsed as code.
- Engine records `js_imported`/`imported_symbols` evidence.

## Stage 12 — JS/TS symbol-level reachability (done)

- Curated vulnerable-symbol dataset (advisory -> affected exports), embedded and
  validated on load; a whole-module entry means every use is affected.
- Findings are refined: affected symbol used -> reachable and escalated;
  imported but unused -> not reachable and down-weighted.
- Evidence: `symbol`, `symbol_source`, `symbol_advisory`, `symbol_not_used`.
- Verified live: the same CVE scores 100 when the affected symbol is used and
  54 when the package is imported for other helpers.
- Assisted entries can raise evidence to `probable` but never produce
  `confirmed` or `not_reachable`; those require a human-reviewed entry and
  complete source coverage.
- Limitation: coverage is bounded by the curated dataset; unlisted advisories
  keep import-level reachability.

## Stage 13 — Project infrastructure (done)

- MIT license, security policy and contributing guide.
- CI: gofmt, vet, race detector, coverage gate (75%) against a PostgreSQL
  service, Docker build and smoke test.
- GoReleaser configuration and tag-triggered release workflow with checksums.
- Multi-stage Dockerfile on distroless with the version injected via ldflags.

## Stage 14 — GitHub Action and CI integration (done)

- Composite action: install a release, scan, upload SARIF; policy and baseline
  inputs.
- Repository `.rastor.yml` and a manual self-scan workflow (dogfooded).
- `docs/CI.md` covers baselines, exit codes, suppressions and optional tools.

## Stage 15 — Quality (done)

- End-to-end CLI tests for every output format, the policy gate and baseline
  mode.
- Fuzz targets for the CVSS parser, the lockfile parsers and the JS/TS
  tokenizer.
- Realistic lockfile corpus with a golden test.
- Coverage gate raised to 75% (measured 78.9% with PostgreSQL integration
  tests).

## Stage 16 — Inventory and reachability honesty (done)

- pnpm 9+ lockfiles parsed as YAML (keys without a leading `/`), including
  importers, packages, snapshots, scopes and dependency edges; real pnpm 9
  fixture in the corpus.
- Inventory coverage records missing/failed/skipped manifests, unpinned
  requirements and declared dependencies without a resolving lockfile. An
  incomplete inventory is never a clean scan; the CLI exits 3 unless
  `--allow-incomplete` is set.
- Reachability distinguishes `confirmed`, `probable`, `not_reachable` and
  `unknown`, with confidence and coverage reasons. Negative conclusions require
  complete source coverage; assisted dataset entries cannot produce them.
- OSV validation: batch cardinality, empty/withdrawn IDs and detail ID mismatch
  fail loudly or are skipped explicitly.
- Priority exposes every factor and a human-readable explanation.
- JS/TS member and namespace aliases are only symbol evidence when called;
  Python import-name aliases and Go AST parsing avoid lexical false positives.

## Stage 17 — Hosted integration contract (done)

- JSON reports carry `schema_version` and `engine_version`; the CLI refuses a
  newer schema for baselines and comparisons, and the store persists both.
- CLI exit codes are distinct: 0 success, 1 policy gate, 2 usage, 3 incomplete
  inventory, 4 runtime failure. Incomplete coverage takes precedence over a
  policy failure.
- `OSV_CACHE_DIR` allows a shared, read-only OSV cache; entries are written
  atomically and remain advisory.
- The API returns `complete`, `schema_version` and `engine_version` and is
  documented as single-tenant and internal.
- Open-core boundary, trademark policy and a hosted deployment checklist are
  documented in `docs/OPEN-CORE.md`, `TRADEMARK.md` and `docs/SAAS.md`.
