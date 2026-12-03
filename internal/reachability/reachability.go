// Package reachability estimates whether vulnerable packages are actually
// imported by the project's source code.
//
// The analysis is heuristic and bounded: it scans a limited number of source
// files (excluding vendor and dependency directories) and looks for import
// statements. A package that is inventoried but never imported is reported as
// not reachable only when the corresponding language files were inspected;
// otherwise its status is unknown.
package reachability

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/rastro-sec/engine/internal/model"
	"github.com/rastro-sec/engine/internal/pathfilter"
)

// Analyzer inspects a workspace for imports.
type Analyzer struct {
	// MaxFiles bounds the number of source files inspected.
	MaxFiles int
	// MaxFileBytes bounds the size of a single inspected file.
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

// ignoredDirs are never traversed during source inspection.
var ignoredDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true,
	"venv": true, "__pycache__": true, ".rastro-work": true, ".gomodcache": true,
	".gocache": true, ".gopath": true, ".pnpm-store": true, "dist": true,
	"build": true, "target": true, "coverage": true,
}

// jsImportRe matches CommonJS, ES module and dynamic imports. Two capture
// groups (double-quoted and single-quoted) avoid backreferences, which RE2 does
// not support.
var jsImportRe = regexp.MustCompile(`(?:require\s*\(\s*|from\s+|import\s*\(\s*|import\s+)(?:"([^"]+)"|'([^']+)')`)

// pyImportRe matches Python import statements.
var pyImportRe = regexp.MustCompile(`^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))`)

// goImportPathRe matches quoted import paths in Go files.
var goImportPathRe = regexp.MustCompile(`"([\w./-]+)"`)

// result holds the modules imported per ecosystem.
type result struct {
	jsImports map[string]bool
	pyImports map[string]bool
	jsFiles   int
	pyFiles   int
	goFiles   int
	goImports map[string]bool
}

// Analyze returns the reachability status per package URL.
//
// A nil value means "unknown" (the language was not present in the workspace);
// true/false are reported only when the relevant sources were inspected.
// excludes are relative path prefixes skipped during the source walk.
func (a *Analyzer) Analyze(root string, deps []model.Dependency, excludes []string) (map[string]*bool, error) {
	res, err := a.inspect(root, excludes)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*bool, len(deps))
	for _, dep := range deps {
		switch dep.Ecosystem {
		case model.EcosystemNPM:
			if res.jsFiles == 0 {
				continue
			}
			reachable := res.jsImports[normalizeJSSpecifier(dep.Name)]
			out[dep.PURL] = &reachable
		case model.EcosystemPyPI:
			if res.pyFiles == 0 {
				continue
			}
			reachable := res.pyImports[strings.ToLower(dep.Name)]
			out[dep.PURL] = &reachable
		case model.EcosystemGo:
			if res.goFiles == 0 {
				continue
			}
			reachable := false
			for imported := range res.goImports {
				if imported == dep.Name || strings.HasPrefix(imported, dep.Name+"/") {
					reachable = true
					break
				}
			}
			out[dep.PURL] = &reachable
		}
	}
	return out, nil
}

// inspect walks the workspace reading supported source files.
func (a *Analyzer) inspect(root string, excludes []string) (result, error) {
	res := result{
		jsImports: make(map[string]bool),
		pyImports: make(map[string]bool),
		goImports: make(map[string]bool),
	}
	filter := pathfilter.New(excludes)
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
		}
		if rel, err := filepath.Rel(root, path); err == nil && filter.Excluded(filepath.ToSlash(rel)) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if read >= a.MaxFiles {
			return filepath.SkipAll
		}
		lang := languageOf(d.Name())
		if lang == "" {
			return nil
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
		switch lang {
		case "js":
			res.jsFiles++
			collectJS(res.jsImports, data)
		case "py":
			res.pyFiles++
			collectPy(res.pyImports, data)
		case "go":
			res.goFiles++
			collectGo(res.goImports, data)
		}
		return nil
	})
	if err != nil {
		return result{}, fmt.Errorf("reachability walk: %w", err)
	}
	return res, nil
}

// collectJS records imported module specifiers.
func collectJS(into map[string]bool, data []byte) {
	for _, match := range jsImportRe.FindAllStringSubmatch(string(data), -1) {
		if len(match) != 3 {
			continue
		}
		spec := match[1]
		if spec == "" {
			spec = match[2]
		}
		if spec != "" {
			into[normalizeJSSpecifier(spec)] = true
		}
	}
}

// normalizeJSSpecifier reduces a specifier to the package name: "lodash/fp" ->
// "lodash", "@scope/pkg/sub" -> "@scope/pkg".
func normalizeJSSpecifier(spec string) string {
	spec = strings.TrimPrefix(spec, "node:")
	if strings.HasPrefix(spec, "@") {
		parts := strings.SplitN(spec, "/", 3)
		if len(parts) >= 2 {
			return parts[0] + "/" + parts[1]
		}
		return spec
	}
	if idx := strings.Index(spec, "/"); idx > 0 {
		return spec[:idx]
	}
	return spec
}

// collectPy records imported top-level modules.
func collectPy(into map[string]bool, data []byte) {
	for _, line := range strings.Split(string(data), "\n") {
		match := pyImportRe.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		module := match[1]
		if module == "" {
			module = match[2]
		}
		if module == "" {
			continue
		}
		top := strings.SplitN(module, ".", 2)[0]
		into[strings.ToLower(top)] = true
	}
}

// collectGo records quoted import paths.
func collectGo(into map[string]bool, data []byte) {
	for _, match := range goImportPathRe.FindAllStringSubmatch(string(data), -1) {
		if len(match) != 2 {
			continue
		}
		path := match[1]
		if strings.Contains(path, "/") || strings.Contains(path, ".") {
			into[path] = true
		}
	}
}

func languageOf(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".js"), strings.HasSuffix(lower, ".jsx"),
		strings.HasSuffix(lower, ".ts"), strings.HasSuffix(lower, ".tsx"),
		strings.HasSuffix(lower, ".mjs"), strings.HasSuffix(lower, ".cjs"):
		return "js"
	case strings.HasSuffix(lower, ".py"):
		return "py"
	case strings.HasSuffix(lower, ".go"):
		return "go"
	}
	return ""
}
