# Architecture

## Goals

`rastor` must be able to analyze a repository **for real**: detect what
dependencies it uses, which of them are vulnerable, whether those vulnerabilities
are reachable, and whether secrets are exposed — producing artifacts that a
security engineer would trust.

## Pipeline

```
                 ┌──────────────┐
  repository ───▶│ Workspace    │  ephemeral clone / local path
                 └──────┬───────┘
                        │
              ┌─────────▼─────────┐
              │ Manifest discovery│  package-lock.json, go.mod, ...
              └─────────┬─────────┘
                        │  []model.Dependency
        ┌───────────────┼────────────────┐
        │               │                │
┌───────▼──────┐ ┌──────▼───────┐ ┌──────▼────────┐
│ SCA (OSV)    │ │ Secrets      │ │ SBOM export   │
│ CVSS v3.1    │ │ (Gitleaks)   │ │ (CycloneDX)   │
└───────┬──────┘ └──────┬───────┘ └───────┬───────┘
        │               │                │
        └───────┬───────┘                │
                │ []model.Finding        │
        ┌───────▼───────┐                │
        │ Reachability  │  (per package) │
        └───────┬───────┘                │
                │                        │
        ┌───────▼────────────────────────▼──┐
        │ Report writer (JSON / CycloneDX)  │
        └───────────────────────────────────┘
```

## Packages

| Package | Responsibility |
|---|---|
| `internal/model` | Domain types: dependencies, findings, severity, packages. No I/O. |
| `internal/cvss` | CVSS v3.1 vector parsing and base-score computation. Pure functions. |
| `internal/manifests` | Manifest discovery, parsing and dependency extraction per ecosystem. |
| `internal/osv` | OSV batch queries, response normalization, severity mapping. |
| `internal/secrets` | Gitleaks integration, evidence redaction. |
| `internal/reachability` | Lexical source analysis: which vulnerable packages are imported, and what coverage gaps make a negative conclusion unsafe? |
| `internal/engine` | Orchestration: stages, parallelism, timeouts, progress events, diffs. |
| `internal/report` | JSON, SARIF 2.1.0 and CycloneDX 1.5 writers. |
| `internal/store` | PostgreSQL persistence for scans, findings, inventories and diffs. |
| `internal/api` | Single-tenant HTTP API and path/rate-limit boundaries. |
| `cmd/rastor` | CLI entrypoint. |

## Design decisions

1. **Offline-first parsing.** Manifest parsing and CVSS scoring never touch the
   network, which keeps scans reproducible and fast. Only the OSV stage makes
   outbound requests, and it sends package coordinates only — never source code.
2. **Package URLs (PURLs) as the supply-chain key.** Dependencies are identified
   by `pkg:<ecosystem>/<name>@<version>`, which maps directly to OSV queries and
   CycloneDX components.
3. **Deterministic findings.** The fingerprint of a finding is derived from its
   stable identity (vulnerability ID + package, or rule + file), never from
   ordering or timestamps, so repeated scans converge on the same set.
4. **Pluggable scanners.** `engine.Scanner` is an interface. SCA and secrets
   scanners are independent and can run in parallel; new scanners (SAST, IaC,
   containers) plug in without touching orchestration.
5. **Redaction is structural.** Secret findings store rule, file and line — the
   secret value never enters the model.
6. **Severity is computed, not guessed.** CVSS v3.1 vectors are parsed and
   scored locally; the GHSA qualitative label is a fallback only.
7. **The JSON report is a versioned contract.** `schema_version` changes only
   for incompatible edits and `engine_version` identifies the producer. The CLI
   refuses a newer schema when reading baselines, and the store persists both
   fields so historical scans remain explainable.
8. **The engine is a single-tenant worker.** Accounts, organizations, queues,
   sandboxes and billing are control-plane concerns. `rastor serve` is an
   internal API with one token and no tenant model; hosting it directly for
   customers is out of scope by design. See [SAAS.md](SAAS.md).
