package manifests

import (
	"regexp"
	"strings"

	"github.com/rastor-sec/engine/internal/model"
)

// goModRequire matches a module requirement line, with or without the
// "require" keyword (block members omit it). Version suffixes may contain
// dashes (pseudo-versions such as v0.0.0-20250102033503-faa5f7b0171c) and
// plus signs (build metadata).
var goModRequire = regexp.MustCompile(`^\s*(?:require\s+)?([\w./-]+(?:/v\d+)?)\s+(v\d+\.\d+\.\d+(?:[-+][\w.+-]+)?)\b`)

// goSumLine matches a go.sum checksum line: "<module> <version> h1:...".
var goSumLine = regexp.MustCompile(`^([\w./-]+(?:/v\d+)?)\s+(v\d+\.\d+\.\d+(?:[-+][\w.+-]+)?)`)

// parseGoMod extracts the modules required by a go.mod file.
//
// Requirements marked "// indirect" are transitive modules that the module
// graph selected, so they are classified as transitive. Only require
// directives are read: retract, exclude, replace and module lines may contain
// version-like tokens but are not dependencies. Comment lines are ignored.
func parseGoMod(data []byte) ([]model.Dependency, error) {
	var deps []model.Dependency
	inRequire := false
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") {
			continue
		}
		if inRequire {
			if trimmed == ")" || strings.HasPrefix(trimmed, ") ") || strings.HasPrefix(trimmed, ")\t") {
				inRequire = false
				continue
			}
			if dep, ok := goRequirement(trimmed); ok {
				deps = append(deps, dep)
			}
			continue
		}
		if trimmed != "require" && !strings.HasPrefix(trimmed, "require ") && !strings.HasPrefix(trimmed, "require(") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(trimmed, "require"))
		if rest == "" {
			continue
		}
		if strings.HasPrefix(rest, "(") {
			inRequire = true
			continue
		}
		if dep, ok := goRequirement(rest); ok {
			deps = append(deps, dep)
		}
	}
	return deps, nil
}

// goRequirement parses one module requirement line (without the require
// keyword) into a dependency.
func goRequirement(line string) (model.Dependency, bool) {
	matches := goModRequire.FindStringSubmatch(line)
	if matches == nil {
		return model.Dependency{}, false
	}
	name := matches[1]
	// Defensive: module paths never consist only of slashes or dots.
	if strings.Trim(name, "/.") == "" {
		return model.Dependency{}, false
	}
	direct := !strings.Contains(line, "// indirect")
	dep := dependency(model.EcosystemGo, name, matches[2], direct)
	dep.Scope = model.ScopeProduction
	return dep, true
}

// parseGoSum extracts every module checksum entry, which includes transitive
// modules. The "/go.mod" checksum line of a module is deduplicated; the caller
// merges modules that are also required in go.mod. Comment lines are ignored.
func parseGoSum(data []byte) ([]model.Dependency, error) {
	seen := make(map[string]bool)
	var deps []model.Dependency
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") {
			continue
		}
		matches := goSumLine.FindStringSubmatch(line)
		if matches == nil {
			continue
		}
		key := matches[1] + "@" + matches[2]
		if seen[key] {
			continue
		}
		seen[key] = true
		deps = append(deps, dependency(model.EcosystemGo, matches[1], matches[2], false))
	}
	return deps, nil
}
