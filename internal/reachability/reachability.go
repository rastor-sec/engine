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
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/rastor-sec/engine/internal/model"
	"github.com/rastor-sec/engine/internal/pathfilter"
)

// Analyzer inspects a workspace for imports.
type Analyzer struct {
	// MaxFiles bounds the number of source files inspected.
	MaxFiles int
	// MaxFileBytes bounds the size of a single inspected file.
	MaxFileBytes int64
}

// Coverage records how much source was inspected. An empty language count is
// not the same as "not reachable": it means the analysis could not decide.
type Coverage struct {
	FilesInspected int            `json:"files_inspected"`
	FilesSkipped   int            `json:"files_skipped"`
	ByLanguage     map[string]int `json:"by_language,omitempty"`
	LimitReached   bool           `json:"limit_reached,omitempty"`
	Reasons        []string       `json:"reasons,omitempty"`
}

func (c *Coverage) addReason(reason string) {
	for _, existing := range c.Reasons {
		if existing == reason {
			return
		}
	}
	c.Reasons = append(c.Reasons, reason)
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
	"venv": true, "__pycache__": true, ".rastor-work": true, ".gomodcache": true,
	".gocache": true, ".gopath": true, ".pnpm-store": true, "dist": true,
	"build": true, "target": true, "coverage": true,
}

// jsImportRe matches CommonJS, ES module and dynamic imports. Two capture
// groups (double-quoted and single-quoted) avoid backreferences, which RE2 does
// not support.
var jsImportRe = regexp.MustCompile(`(?:require\s*\(\s*|from\s+|import\s*\(\s*|import\s+)(?:"([^"]+)"|'([^']+)')`)

// pyImportRe matches Python import statements.
var pyImportRe = regexp.MustCompile(`^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))`)

// dynamicJSImportRe detects require()/import() calls whose argument is not a
// string literal. A package loaded that way cannot be matched to the
// inventory, so a negative reachability conclusion is unsafe.
var dynamicJSImportRe = regexp.MustCompile(`\b(?:require|import)\s*\(\s*[^'"\s)]`)

// dynamicPyImportRe detects the common runtime-import helpers. Their module
// argument may be computed, so the static import scan cannot see the result.
var dynamicPyImportRe = regexp.MustCompile(`\b(?:importlib\s*\.\s*import_module|import_module|__import__)\s*\(`)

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
	out, _, err := a.AnalyzeWithCoverage(root, deps, excludes)
	return out, err
}

// AnalyzeWithCoverage is Analyze plus source coverage. Callers must not treat a
// negative result as "not reachable" when coverage is incomplete.
func (a *Analyzer) AnalyzeWithCoverage(root string, deps []model.Dependency, excludes []string) (map[string]*bool, Coverage, error) {
	res, coverage, err := a.inspect(root, excludes)
	if err != nil {
		return nil, coverage, err
	}
	out := make(map[string]*bool, len(deps))
	needsJS, needsPy, needsGo := false, false, false
	for _, dep := range deps {
		switch dep.Ecosystem {
		case model.EcosystemNPM:
			needsJS = true
			if res.jsFiles == 0 {
				continue
			}
			reachable := res.jsImports[normalizeJSSpecifier(dep.Name)]
			out[dep.PURL] = &reachable
		case model.EcosystemPyPI:
			needsPy = true
			if res.pyFiles == 0 {
				continue
			}
			reachable := pythonImportMatches(res.pyImports, dep.Name)
			out[dep.PURL] = &reachable
		case model.EcosystemGo:
			needsGo = true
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
	if needsJS && res.jsFiles == 0 {
		coverage.addReason("no JavaScript/TypeScript source files inspected")
	}
	if needsPy && res.pyFiles == 0 {
		coverage.addReason("no Python source files inspected")
	}
	if needsGo && res.goFiles == 0 {
		coverage.addReason("no Go source files inspected")
	}
	if coverage.FilesInspected == 0 {
		coverage.addReason("no source files inspected")
	}
	return out, coverage, nil
}

// inspect walks the workspace reading supported source files.
func (a *Analyzer) inspect(root string, excludes []string) (result, Coverage, error) {
	res := result{
		jsImports: make(map[string]bool),
		pyImports: make(map[string]bool),
		goImports: make(map[string]bool),
	}
	coverage := Coverage{ByLanguage: map[string]int{}}
	filter := pathfilter.New(excludes)
	dynamicJS, dynamicPy := false, false
	read := 0
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			// A directory or file that could not be read hides source code.
			// Record it so negatives degrade to unknown instead of claiming
			// complete coverage.
			coverage.addReason(fmt.Sprintf("%s: %v", path, walkErr))
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			coverage.FilesSkipped++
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
		lang := languageOf(d.Name())
		if lang == "" {
			return nil
		}
		if read >= a.MaxFiles {
			coverage.LimitReached = true
			coverage.addReason(fmt.Sprintf("source file limit (%d) reached", a.MaxFiles))
			return filepath.SkipAll
		}
		info, err := d.Info()
		if err != nil {
			coverage.FilesSkipped++
			coverage.addReason(fmt.Sprintf("%s: %v", path, err))
			return nil
		}
		if a.MaxFileBytes > 0 && info.Size() > a.MaxFileBytes {
			coverage.FilesSkipped++
			coverage.addReason(fmt.Sprintf("%s: file exceeds %d bytes", path, a.MaxFileBytes))
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			coverage.FilesSkipped++
			coverage.addReason(fmt.Sprintf("%s: %v", path, err))
			return nil
		}
		read++
		coverage.FilesInspected++
		coverage.ByLanguage[lang]++
		switch lang {
		case "js":
			res.jsFiles++
			collectJS(res.jsImports, data)
			if dynamicJSImportRe.Match(data) {
				dynamicJS = true
			}
		case "py":
			res.pyFiles++
			collectPy(res.pyImports, data)
			if dynamicPyImportRe.Match(data) {
				dynamicPy = true
			}
		case "go":
			res.goFiles++
			if !collectGo(res.goImports, data) {
				coverage.addReason(fmt.Sprintf("%s: Go source could not be parsed; imports not analyzed", path))
			}
		}
		return nil
	})
	if err != nil {
		return result{}, coverage, fmt.Errorf("reachability walk: %w", err)
	}
	if dynamicJS {
		coverage.addReason("dynamic JavaScript imports with non-literal specifiers were found; a package loaded at runtime may be missing from the static scan")
	}
	if dynamicPy {
		coverage.addReason("dynamic Python imports were found; a package loaded at runtime may be missing from the static scan")
	}
	return res, coverage, nil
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
		if pkg := normalizeJSSpecifier(spec); pkg != "" {
			into[pkg] = true
		}
	}
}

// normalizeJSSpecifier reduces a specifier to the package name: "lodash/fp" ->
// "lodash", "@scope/pkg/sub" -> "@scope/pkg". Relative paths and tsconfig-style
// aliases are ignored because they do not name a registry package.
func normalizeJSSpecifier(spec string) string {
	spec = strings.TrimSpace(spec)
	if spec == "" || strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") ||
		strings.HasPrefix(spec, "~") || strings.HasPrefix(spec, "#") ||
		strings.HasPrefix(spec, "node:") {
		return ""
	}
	if strings.HasPrefix(spec, "@/") {
		return ""
	}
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

// pythonImportNames maps common distribution names to the top-level module
// they install. Most packages match their normalized name; this table covers
// the frequent exceptions.
var pythonImportNames = map[string]string{
	"beautifulsoup4":        "bs4",
	"pyyaml":                "yaml",
	"python-dateutil":       "dateutil",
	"pillow":                "pil",
	"scikit-learn":          "sklearn",
	"opencv-python":         "cv2",
	"opencv-contrib-python": "cv2",
	"pycryptodome":          "crypto",
	"mysqlclient":           "mysqldb",
	"psycopg2-binary":       "psycopg2",
	"python-dotenv":         "dotenv",
	"protobuf":              "google",
	"grpcio":                "grpc",
	"ruamel.yaml":           "ruamel",
	"attrs":                 "attr",
	"pyserial":              "serial",
	"pymysql":               "pymysql",
	"pyjwt":                 "jwt",
	"python-multipart":      "multipart",
	"msgpack-python":        "msgpack",
	"django":                "django",
	"flask":                 "flask",
	"requests":              "requests",
}

// pythonImportName returns the normalized top-level module name for a PyPI
// distribution. It also returns the first alias when one exists.
func pythonImportName(name string) string {
	normalized := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(name), "_", "-"))
	if alias, ok := pythonImportNames[normalized]; ok {
		return alias
	}
	return strings.ToLower(strings.ReplaceAll(name, "-", "_"))
}

// pythonImportMatches reports whether a dependency name is imported. It checks
// the normalized distribution name and the common alias table.
func pythonImportMatches(imports map[string]bool, name string) bool {
	normalized := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(name), "_", "-"))
	candidates := []string{
		pythonImportName(name),
		strings.ToLower(strings.ReplaceAll(name, "-", "_")),
		strings.ToLower(strings.ReplaceAll(name, "_", "-")),
		// Distributions such as "zope.interface" install a top-level package
		// named after the first segment.
		strings.SplitN(normalized, ".", 2)[0],
	}
	for key, alias := range pythonImportNames {
		if key == normalized {
			candidates = append(candidates, alias)
		}
	}
	for _, candidate := range candidates {
		if imports[candidate] {
			return true
		}
	}
	return false
}

// collectGo records import paths using the Go AST. Regex extraction of quoted
// strings produced false positives from ordinary string literals. It reports
// whether the file parsed; callers must treat a parse failure as a coverage
// gap instead of guessing.
func collectGo(into map[string]bool, data []byte) bool {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", data, parser.ImportsOnly)
	if err != nil || file == nil {
		return false
	}
	for _, spec := range file.Imports {
		path, err := strconv.Unquote(spec.Path.Value)
		if err != nil || path == "" {
			continue
		}
		into[path] = true
	}
	return true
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
