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
	KindPipfile         Kind = "pipfile"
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
	sources, _, err := DiscoverWithCoverage(root, excludes)
	return sources, err
}

// DiscoverWithCoverage is Discover plus the paths that could not be inspected.
// A caller that ignores problems cannot distinguish "no manifests" from "the
// manifests were unreadable".
func DiscoverWithCoverage(root string, excludes []string) ([]Source, []string, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, nil, fmt.Errorf("open scan root: %w", err)
	}
	if !info.IsDir() {
		return nil, nil, fmt.Errorf("scan root %q is not a directory", root)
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
	var problems []string
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", path, relErr))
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
			// Unreadable directories must not abort the whole inventory, but
			// they do hide manifests and must be reported as a coverage gap.
			problems = append(problems, fmt.Sprintf("%s: %v", rel, walkErr))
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
			if ecosystem, unsupported := unsupportedManifest(filepath.Join(root, rel), d.Name()); unsupported {
				// Silently ignoring a manifest from another ecosystem would
				// turn "not inventoried" into "clean". Record the gap.
				problems = append(problems, fmt.Sprintf("%s: %s manifest is not supported; its dependencies are not inventoried", rel, ecosystem))
			}
			return nil
		}
		sources = append(sources, Source{Path: rel, Kind: kind})
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	sort.Slice(sources, func(i, j int) bool { return sources[i].Path < sources[j].Path })
	return sources, problems, nil
}

// unsupportedManifests lists dependency manifests from ecosystems the engine
// cannot inventory. Discovering one is a coverage gap: without this check a
// polyglot repository would report zero dependencies for that ecosystem and
// could be presented as clean.
var unsupportedManifests = map[string]string{
	"cargo.toml":               "Rust",
	"cargo.lock":               "Rust",
	"pom.xml":                  "Maven",
	"build.gradle":             "Gradle",
	"build.gradle.kts":         "Gradle",
	"composer.json":            "PHP",
	"composer.lock":            "PHP",
	"gemfile":                  "Ruby",
	"gemfile.lock":             "Ruby",
	"packages.config":          "NuGet",
	"directory.packages.props": "NuGet",
	"pubspec.yaml":             "Dart",
	"pubspec.lock":             "Dart",
	"package.swift":            "Swift",
	"conanfile.txt":            "Conan",
	"conanfile.py":             "Conan",
	"vcpkg.json":               "vcpkg",
	"mix.exs":                  "Elixir",
	"mix.lock":                 "Elixir",
	"shard.yml":                "Crystal",
	"shard.lock":               "Crystal",
	"project.clj":              "Clojure",
	"deps.edn":                 "Clojure",
	"stack.yaml":               "Haskell",
	"stack.yaml.lock":          "Haskell",
	"environment.yml":          "Conda",
	"environment.yaml":         "Conda",
	"build.sbt":                "Scala",
	"paket.dependencies":       ".NET (Paket)",
	"paket.lock":               ".NET (Paket)",
	"bower.json":               "Bower",
	"deno.json":                "Deno",
	"deno.jsonc":               "Deno",
}

// legacyPythonManifests are Python packaging files that only declare
// dependencies when they contain a dependency keyword. A bare setup.py shim or
// a setup.cfg holding lint configuration is not a coverage gap.
var legacyPythonManifests = map[string]string{
	"setup.py":  "Python (setup.py)",
	"setup.cfg": "Python (setup.cfg)",
}

// unsupportedManifestSuffixes covers manifest formats identified by extension.
var unsupportedManifestSuffixes = map[string]string{
	".gemspec": "Ruby",
	".csproj":  "NuGet",
	".fsproj":  "NuGet",
	".vbproj":  "NuGet",
	".cabal":   "Haskell",
}

// unsupportedManifest reports the ecosystem of an unsupported dependency
// manifest. requirements*.in files are pip-tools inputs, not resolved lockfiles.
// A legacy Python packaging file only counts when it actually declares
// dependencies, so a lint-only setup.cfg is not reported as a gap.
func unsupportedManifest(path, name string) (string, bool) {
	lower := strings.ToLower(name)
	if ecosystem, ok := unsupportedManifests[lower]; ok {
		return ecosystem, true
	}
	if ecosystem, ok := legacyPythonManifests[lower]; ok {
		if declaresPythonDependencies(path) {
			return ecosystem, true
		}
		return "", false
	}
	for suffix, ecosystem := range unsupportedManifestSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return ecosystem, true
		}
	}
	if strings.HasPrefix(lower, "requirements") && strings.HasSuffix(lower, ".in") {
		return "Python (pip-tools requirements.in)", true
	}
	return "", false
}

// maxLegacyManifestBytes bounds the content check for setup.py/setup.cfg.
const maxLegacyManifestBytes = 1 << 20

// declaresPythonDependencies conservatively detects a legacy packaging file
// that lists dependencies. Unreadable or oversized files are treated as
// declaring dependencies so they are reported instead of silently skipped.
func declaresPythonDependencies(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.Size() > maxLegacyManifestBytes {
		return true
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return true
	}
	text := strings.ToLower(string(data))
	for _, key := range []string{"install_requires", "extras_require", "setup_requires", "dependency_links"} {
		if strings.Contains(text, key) {
			return true
		}
	}
	return false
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
	case lower == "pipfile":
		return KindPipfile, true
	case lower == "pyproject.toml":
		return KindPyproject, true
	case strings.HasPrefix(lower, "requirements") && strings.HasSuffix(lower, ".txt"):
		return KindRequirementsTxt, true
	}
	return "", false
}
