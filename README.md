# appsec-engine

A real, self-contained **software supply-chain analysis engine** for Go projects.

`appsec-engine` inventories the dependencies of a repository, matches them against
the OSV vulnerability database, computes real CVSS v3.1 base scores, estimates
whether vulnerable packages are actually reachable, and produces standard
artifacts (JSON reports and CycloneDX SBOMs). It is designed to run as a
library, a CLI, and — in later stages — a worker behind a queue.

## Status

Development is organized in stages; each stage is a self-contained, tested
increment. See [docs/ROADMAP.md](docs/ROADMAP.md) for the current status.

| Stage | Scope | Status |
|---|---|---|
| 0 | Repository scaffold, domain model, configuration, CLI skeleton | done |
| 1 | Manifest discovery and parsing (npm, pnpm, yarn, Go, PyPI), PURL, CycloneDX SBOM | in progress |
| 2 | OSV client with CVSS v3.1 scoring and vulnerability enrichment | planned |
| 3 | Secrets scanning (Gitleaks) with redaction and rule metadata | planned |
| 4 | Reachability analysis for vulnerable packages | planned |
| 5 | Engine orchestration: parallel scanners, progress events, diffs | planned |
| 6 | Persistence (PostgreSQL) and HTTP API | planned |

## Usage (current stage)

```bash
# Build
make build

# Inventory a repository and print a JSON report
./bin/appsec-engine scan --path /path/to/repo --format json

# Produce a CycloneDX 1.5 SBOM
./bin/appsec-engine scan --path /path/to/repo --format cyclonedx --out sbom.json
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
