// Package jssymbols extracts which packages and symbols a JavaScript or
// TypeScript project actually uses.
//
// The analysis is lexical but precise enough for reachability: it understands
// ES modules (named, default, namespace and dynamic imports), CommonJS
// require() forms (destructuring, namespace and member chains), re-exports and
// type-only imports (which are erased at runtime and must not count as usage).
// It reports, per package, whether the package is imported and which of its
// symbols are actually called (or explicitly extracted, for require chains).
package jssymbols

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/rastor-sec/engine/internal/pathfilter"
)

// Usage is what a project uses from one package.
type Usage struct {
	// Imported is true when the package is imported anywhere.
	Imported bool
	// Dynamic is true when the package is loaded through a dynamic import().
	// Symbols accessed through the returned namespace cannot be resolved
	// statically, so a missing symbol is not evidence of absence.
	Dynamic bool
	// Symbols are the package symbols the project calls (function names or
	// members), or explicitly extracts through require chains. "default"
	// appears when the default export is called.
	Symbols map[string]bool
}

// Symbols returns the used symbols sorted.
func (u *Usage) SortedSymbols() []string {
	out := make([]string, 0, len(u.Symbols))
	for symbol := range u.Symbols {
		out = append(out, symbol)
	}
	sort.Strings(out)
	return out
}

// Analyzer walks a workspace extracting JS/TS usage.
type Analyzer struct {
	MaxFiles     int
	MaxFileBytes int64
}

// New creates an analyzer. Non-positive limits fall back to safe defaults.
func New(maxFiles int, maxFileBytes int64) *Analyzer {
	if maxFiles <= 0 {
		maxFiles = 5000
	}
	if maxFileBytes <= 0 {
		maxFileBytes = 1 << 20
	}
	return &Analyzer{MaxFiles: maxFiles, MaxFileBytes: maxFileBytes}
}

// Analyze returns the usage per package name.
func (a *Analyzer) Analyze(root string, excludes []string) (map[string]*Usage, error) {
	filter := pathfilter.New(excludes)
	usages := make(map[string]*Usage)
	read := 0

	err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if ignoredDirs[strings.ToLower(d.Name())] {
				return filepath.SkipDir
			}
			if rel, err := filepath.Rel(root, path); err == nil && filter.Excluded(filepath.ToSlash(rel)) {
				return filepath.SkipDir
			}
			return nil
		}
		if !isJSSource(d.Name()) {
			return nil
		}
		if rel, err := filepath.Rel(root, path); err == nil && filter.Excluded(filepath.ToSlash(rel)) {
			return nil
		}
		if read >= a.MaxFiles {
			return filepath.SkipAll
		}
		info, err := d.Info()
		if err != nil || (a.MaxFileBytes > 0 && info.Size() > a.MaxFileBytes) {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		read++
		for pkg, usage := range analyzeFile(tokenize(data)) {
			mergeUsage(usages, pkg, usage)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("js usage walk: %w", err)
	}
	return usages, nil
}

// mergeUsage merges file usage into the workspace usage.
func mergeUsage(into map[string]*Usage, pkg string, usage *Usage) {
	existing, ok := into[pkg]
	if !ok {
		existing = &Usage{Symbols: map[string]bool{}}
		into[pkg] = existing
	}
	existing.Imported = existing.Imported || usage.Imported
	existing.Dynamic = existing.Dynamic || usage.Dynamic
	for symbol := range usage.Symbols {
		existing.Symbols[symbol] = true
	}
}

// ignoredDirs are never traversed: dependency stores and build outputs.
var ignoredDirs = map[string]bool{
	"node_modules": true, ".git": true, "vendor": true, "dist": true,
	"build": true, "coverage": true, ".next": true, ".nuxt": true,
	".cache": true, ".pnpm-store": true, ".turbo": true, ".venv": true,
	"venv": true, "__pycache__": true, ".rastor-work": true,
}

func isJSSource(name string) bool {
	lower := strings.ToLower(name)
	for _, ext := range []string{".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}
