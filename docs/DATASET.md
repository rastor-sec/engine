# Curated vulnerable-symbol dataset

`internal/vulnsymbols/data.json` maps npm advisories to the exported symbols they
affect. GitHub advisories do not publish this as machine-readable data, so it is
curated and every entry names its source.

## Current coverage

- **28 advisories**
- **22 npm packages**

Run:

```bash
rastor dataset
```

The same counts are included in every JSON report as
`stats.curated_advisories` and `stats.curated_packages`.

## Rules

- An entry must include the package, at least one CVE/GHSA alias, a one-line
  note and a source URL.
- `confidence` is `human` (reviewed against the advisory; the default for the
  original entries) or `assisted` (generated or machine-extracted). Assisted
  entries can raise a finding to `probable` but can never produce
  `not_reachable` or `confirmed`.
- `symbols` lists only symbols the advisory identifies. If the advisory affects
  every use of the package, `symbols` is empty and the engine reports `module`.
- If no entry matches, the finding keeps `import` (or `unknown` when no source
  was inspected). The engine never invents `not_used`.
- Entries are matched by package **and** advisory alias, so an advisory for one
  package cannot refine another.
- A missing symbol is safer than a wrong one: prefer `module-wide` over guessing.
- An absent symbol only concludes `not_reachable` when the entry is
  human-reviewed and source coverage is complete; otherwise the absence is
  recorded as weak signal (`symbol_absence_weak`).

## Packages

| Package | Advisories | Evidence |
|---|---|---|
| lodash | 6 | `template`, `zipObjectDeep`, `zipWith`, `defaultsDeep`, `merge`, `mergeWith`, `toNumber`, `trim`, `trimStart`, `trimEnd` |
| axios | 2 | module-wide |
| express | 1 | module-wide |
| minimist | 1 | module-wide |
| qs | 1 | `parse` |
| json5 | 1 | `parse` |
| ejs | 1 | `renderFile` |
| node-fetch | 1 | module-wide |
| semver | 1 | module-wide |
| tar | 1 | module-wide |
| nth-check | 1 | module-wide |
| word-wrap | 1 | module-wide |
| tough-cookie | 1 | module-wide |
| follow-redirects | 1 | module-wide |
| path-to-regexp | 1 | module-wide |
| body-parser | 1 | module-wide |
| cookie | 1 | module-wide |
| send | 1 | module-wide |
| serve-static | 1 | module-wide |
| micromatch | 1 | module-wide |
| braces | 1 | module-wide |
| ws | 1 | module-wide |

## Limitations

- npm only. Go reachability comes from `govulncheck`, not this dataset.
- This is not a complete vulnerability database; it is the subset where Rastor
  can make a symbol-level or whole-package claim.
- Every source is an advisory link; corrections should update both the entry and
  its regression test.

## Adding an entry

1. Add the package, aliases, symbols, note and source to `data.json`.
2. Add a lookup assertion in `internal/vulnsymbols/vulnsymbols_test.go`.
3. Run `rastor dataset` and `make test`.
4. If the entry is used by the benchmark, add a case in `benchmark/bench.go`.
