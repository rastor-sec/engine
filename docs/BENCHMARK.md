# Reachability benchmark

A small, reproducible conformance benchmark for Rastor's reachability evidence.
It is **not** a global SCA accuracy benchmark: it measures whether the engine
classifies known cases correctly against a frozen advisory snapshot.

## Run

```bash
make bench
# or
go run ./cmd/bench
go run ./cmd/bench -json
```

The command exits non-zero if any expected finding is missing, a false positive
appears, the reachability level differs, or a priority check fails. CI runs it on
every push.

## Corpus

Real npm package versions and advisories, with small source fixtures and
recorded OSV responses. No network is used.

| Case | Evidence | Why |
|---|---|---|
| `lodash-template-symbol` | `symbol` | `_.template` is used; CVE-2021-23337 affects `template` |
| `lodash-get-not-used` | `not_used` | lodash is imported but only `_.get` is used |
| `lodash-import-only-not-used` | `not_used` | `import { template }` without a call is not symbol evidence |
| `lodash-zip-used` | `symbol` | `_.zipObjectDeep` is used; CVE-2020-8203 affects it |
| `lodash-multi-advisory` | `symbol` + `not_used` | two advisories on one package, different symbols |
| `axios-module` | `module` | whole-package advisory and axios is imported |
| `express-module` | `module` | whole-package advisory and express is imported |
| `minimist-module` | `module` | whole-package advisory and minimist is imported |
| `qs-parse-symbol` | `symbol` | CVE-2022-24999 affects `qs.parse` |
| `qs-stringify-not-used` | `not_used` | qs is imported but only `stringify` is used |
| `json5-parse-symbol` | `symbol` | CVE-2022-46175 affects `JSON5.parse` |
| `ejs-renderfile-symbol` | `symbol` | CVE-2022-29078 affects `ejs.renderFile` |
| `held-out-import-only` | `import` | express open redirect advisory not in the curated dataset |
| `held-out-not-imported` | `not_imported` | same held-out advisory, package not imported |
| `not-imported` | `not_imported` | curated advisory, package not imported |
| `no-source-unknown` | `unknown` | no source files inspected |
| `clean` | no finding | dependency without advisories |

## Results

```
cases:                 17
findings:              17
expected findings:     17
matched:               17
false positives:       0
reachability exact:    17/17 (100.0%)
precision:             100.0%
recall:                100.0%
actionable findings:   9/17 (52.9%)
```

The corpus is balanced: almost half of the expected findings are intentionally
non-actionable (`not_used`, `not_imported`, `unknown`, `import`). The
`actionable findings` ratio is therefore a regression signal, not a claim about
real-world noise reduction.

## What this does not measure

- Global CVE detection recall or precision against live OSV.
- Real-world noise reduction on large repositories.
- Coverage of the JS/TS curated dataset beyond the cases above.
- Go `govulncheck` behavior (covered by unit tests, not this corpus).
- Secret scanning.

Those need a larger, independently labeled corpus. This benchmark exists to stop
regressions in the evidence semantics and to make the current coverage
auditable.

## Adding a case

1. Add an advisory to `advisoryCatalog` (or reuse one).
2. Add a `Case` to `corpus()` with the manifest, source and expected evidence.
3. Run `make bench` and update this document if the corpus size changes.
