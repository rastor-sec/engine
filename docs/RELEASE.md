# Releasing Rastor

This checklist describes how to publish a new release.

## Prerequisites

- Push access to `github.com/rastor-sec/engine`.
- GitHub Actions enabled. The release workflow uses the repository
  `GITHUB_TOKEN`; no extra secret is required.
- The default branch is green: formatting, vet, race tests, coverage gate and
  the Docker build.

## Before tagging

```bash
git status                     # clean tree
make test                      # unit tests
make race                      # race detector
make cover                     # coverage (>= 75%)
```

Scan the repository with its own policy (dogfooding):

```bash
go build -o bin/rastor ./cmd/rastor
./bin/rastor scan --path . --policy .rastor.yml \
  --exclude examples,internal/manifests/testdata \
  --exclude .gocache,.gomodcache,.gopath,bin
```

This must exit 0. Optionally validate the release configuration locally:

```bash
make release-check   # requires goreleaser
```

Before tagging, verify the integration contract:

- `rastor scan --format json` emits `schema_version` and `engine_version`.
- The exit-code tests pass (`go test ./cmd/rastor`): 0 success, 1 policy,
  2 usage, 3 incomplete, 4 runtime.
- If a JSON field was removed or its meaning changed, `ReportSchemaVersion` was
  bumped and the changelog says so.
- The API persists `schema_version` and `engine_version` with each scan.

## Tag and publish

Move the `CHANGELOG.md` entry from `Unreleased` to the release version and add
its link before tagging.

```bash
git tag -a v0.10.0 -m "Rastor v0.10.0"
git push origin main
git push origin v0.10.0
```

The `Release` workflow then:

1. Builds `rastor` for linux/darwin/windows and amd64/arm64 with the version
   injected through ldflags.
2. Publishes archives, `checksums.txt` and generated release notes.
3. Builds and pushes the multi-arch image to `ghcr.io/rastor-sec/engine`.

## Verify the release

- The release page lists six archives plus `checksums.txt`; `LICENSE`,
  `README.md` and `TRADEMARK.md` are included in each archive.
- `./rastor version` prints the tagged version.
- `docker run --rm ghcr.io/rastor-sec/engine:0.10.0 version` prints the same version.
- The GitHub Action resolves `latest` and runs:

```yaml
- uses: rastor-sec/engine@v0.10.0
  with:
    path: .
    policy: .rastor.yml
```

## After publishing

- Announce the release with the reachability example (same CVE, different
  symbol usage: priority 100 vs 54).
- Optionally list the action in the GitHub Marketplace; the manifest already
  declares name, description and branding.
