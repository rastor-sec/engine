# Releasing Rastro

This checklist describes how to publish a new release.

## Prerequisites

- Push access to `github.com/rastro-sec/engine`.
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
go build -o bin/rastro ./cmd/rastro
./bin/rastro scan --path . --policy .rastro.yml \
  --exclude examples,internal/manifests/testdata \
  --exclude .gocache,.gomodcache,.gopath,bin
```

This must exit 0. Optionally validate the release configuration locally:

```bash
make release-check   # requires goreleaser
```

## Tag and publish

```bash
git tag -a v0.1.0 -m "Rastro v0.1.0"
git push origin main
git push origin v0.1.0
```

The `Release` workflow then:

1. Builds `rastro` for linux/darwin/windows and amd64/arm64 with the version
   injected through ldflags.
2. Publishes archives, `checksums.txt` and generated release notes.
3. Builds and pushes the multi-arch image to `ghcr.io/rastro-sec/engine`.

## Verify the release

- The release page lists six archives plus `checksums.txt`; `LICENSE` and
  `README.md` are included in each archive.
- `./rastro version` prints the tagged version.
- `docker run --rm ghcr.io/rastro-sec/engine:v0.1.0 version` prints the same version.
- The GitHub Action resolves `latest` and runs:

```yaml
- uses: rastro-sec/engine@v0.1.0
  with:
    path: .
    policy: .rastro.yml
```

## After publishing

- Move the `CHANGELOG.md` entry from `Unreleased` to the released version.
- Announce the release with the reachability example (same CVE, different
  symbol usage: priority 100 vs 66).
- Optionally list the action in the GitHub Marketplace; the manifest already
  declares name, description and branding.
