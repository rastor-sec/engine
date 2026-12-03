package manifests

import (
	"regexp"
	"strings"

	"github.com/rastro-sec/engine/internal/model"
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
// Requirements in go.mod are the modules the project asked for, so they are
// classified as direct. Comment lines (// and /* */) are ignored.
func parseGoMod(data []byte) ([]model.Dependency, error) {
	var deps []model.Dependency
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") {
			continue
		}
		matches := goModRequire.FindStringSubmatch(line)
		if matches == nil {
			continue
		}
		name := matches[1]
		// Defensive: module paths never consist only of slashes.
		if strings.Trim(name, "/.") == "" {
			continue
		}
		deps = append(deps, dependency(model.EcosystemGo, name, matches[2], true))
	}
	return deps, nil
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
