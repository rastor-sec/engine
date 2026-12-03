# Architecture

## Goals

`appsec-engine` must be able to analyze a repository **for real**: detect what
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
| `internal/reachability` | Static heuristic: is a vulnerable package imported by the codebase? |
| `internal/engine` | Orchestration: stages, parallelism, timeouts, progress events, diffs. |
| `internal/report` | JSON report and CycloneDX 1.5 writers. |
| `cmd/appsec-engine` | CLI entrypoint. |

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
