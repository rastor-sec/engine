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

## Stage 2 — Vulnerability matching

- OSV batch client with retry/backoff and a persistent cache.
- CVSS v3.1 parser and base-score calculator.
- Finding normalization with aliases (CVE/GHSA), affected ranges and fix versions.

## Stage 3 — Secrets

- Gitleaks runner with timeouts.
- Rule metadata, redacted evidence, deterministic fingerprints.

## Stage 4 — Reachability

- Import analysis per ecosystem to flag "reachable" vulnerable packages.
- Priority adjustment based on reachability and directness.

## Stage 5 — Engine orchestration

- Parallel scanners, per-stage timeouts, progress events.
- Scan diffs (new / recurring / resolved findings).
- SARIF output.

## Stage 6 — Persistence and API

- PostgreSQL schema, repository layer, migrations.
- HTTP API for scans, findings, inventories and diffs.
