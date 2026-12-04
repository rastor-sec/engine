// Package manifests discovers and parses dependency manifests.
//
// Parsing is fully offline and deterministic: the package reads files from an
// already materialized workspace and never performs network or shell calls.
package manifests

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Kind identifies a supported manifest format.
type Kind string

const (
	KindPackageLock     Kind = "npm-package-lock"
	KindPNPMLock        Kind = "pnpm-lock"
	KindYarnLock        Kind = "yarn-lock"
	KindGoMod           Kind = "go-mod"
	KindGoSum           Kind = "go-sum"
	KindRequirementsTxt Kind = "pypi-requirements"
	KindPackageJSON     Kind = "npm-package-json"
	KindPoetryLock      Kind = "poetry-lock"
	KindUVLock          Kind = "uv-lock"
	KindPipfileLock     Kind = "pipfile-lock"
	KindPyproject       Kind = "pyproject-toml"
)

// Source is a discovered manifest file.
type Source struct {
	// Path is the manifest path relative to the scanned root, slash-separated.
	Path string
	Kind Kind
}

// ignoredDirs are never traversed: they contain third-party code, tool caches
// or engine artifacts rather than project manifests.
var ignoredDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	".venv":        true,
	"venv":         true,
	"__pycache__":  true,
	".rastor-work": true,
	// Local tool caches (Go modules/builds, package managers).
	".gomodcache":   true,
	".gocache":      true,
	".gopath":       true,
	".npm-cache":    true,
	".pnpm-store":   true,
	".pnpm-state":   true,
	".localappdata": true,
	".userprofile":  true,
	".tmp":          true,
}

// Discover walks root and returns the supported manifests, sorted by path.
//
// excludes are path prefixes (slash-separated, relative to root) that are
// skipped entirely; they let callers keep fixtures or vendored tools out of the
// inventory (for example "internal/integration/testdata").
func Discover(root string, excludes []string) ([]Source, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("open scan root: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("scan root %q is not a directory", root)
	}
	excluded := func(rel string) bool {
		for _, ex := range excludes {
			ex = strings.TrimSuffix(strings.TrimSpace(filepath.ToSlash(ex)), "/")
			if ex == "" {
				continue
			}
			if rel == ex || strings.HasPrefix(rel, ex+"/") {
				return true
			}
		}
		return false
	}

	var sources []Source
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if excluded(rel) {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if walkErr != nil {
			// Unreadable directories must not abort the whole inventory.
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if ignoredDirs[strings.ToLower(d.Name())] {
				return filepath.SkipDir
			}
			return nil
		}
		kind, ok := kindFor(d.Name())
		if !ok {
			return nil
		}
		sources = append(sources, Source{Path: rel, Kind: kind})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(sources, func(i, j int) bool { return sources[i].Path < sources[j].Path })
	return sources, nil
}

// kindFor maps a file name to a manifest kind.
func kindFor(name string) (Kind, bool) {
	lower := strings.ToLower(name)
	switch {
	case lower == "package-lock.json":
		return KindPackageLock, true
	case lower == "pnpm-lock.yaml":
		return KindPNPMLock, true
	case lower == "yarn.lock":
		return KindYarnLock, true
	case lower == "go.mod":
		return KindGoMod, true
	case lower == "go.sum":
		return KindGoSum, true
	case lower == "package.json":
		return KindPackageJSON, true
	case lower == "poetry.lock":
		return KindPoetryLock, true
	case lower == "uv.lock":
		return KindUVLock, true
	case lower == "pipfile.lock":
		return KindPipfileLock, true
	case lower == "pyproject.toml":
		return KindPyproject, true
	case strings.HasPrefix(lower, "requirements") && strings.HasSuffix(lower, ".txt"):
		return KindRequirementsTxt, true
	}
	return "", false
}
