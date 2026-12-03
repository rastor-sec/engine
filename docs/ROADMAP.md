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

- `.appsec.yml` with `fail_on`, `fail_on_reachable` and fingerprint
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
