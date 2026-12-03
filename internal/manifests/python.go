package manifests

import (
	"regexp"
	"strings"

	"github.com/rastor-sec/engine/internal/model"
)

// requirementLine matches "package==version" and "package===version" entries,
// allowing extras such as "requests[security]==2.31.0" and trailing comments.
var requirementLine = regexp.MustCompile(`^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*(?:===|==)\s*(\d+(?:\.\d+)*(?:[a-z0-9.+-]*)?)`)

// parseRequirements extracts pinned packages from a pip requirements file.
//
// Only pinned dependencies (== / ===) can be inventoried reliably; ranges and
// environment markers are intentionally ignored.
func parseRequirements(data []byte) ([]model.Dependency, error) {
	var deps []model.Dependency
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		// Strip inline comments.
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = line[:idx]
		}
		matches := requirementLine.FindStringSubmatch(line)
		if matches == nil {
			continue
		}
		deps = append(deps, dependency(model.EcosystemPyPI, matches[1], matches[2], true))
	}
	return deps, nil
}
