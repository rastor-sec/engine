package manifests

import (
	"encoding/json"
	"fmt"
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

// parseTomlPackageLock extracts resolved packages from poetry.lock and uv.lock.
// Both formats list one [[package]] block per resolved distribution with
// `name = "..."` and `version = "..."` fields.
func parseTomlPackageLock(data []byte) ([]model.Dependency, error) {
	var deps []model.Dependency
	name, version := "", ""
	commit := func() {
		if name != "" && version != "" {
			deps = append(deps, dependency(model.EcosystemPyPI, name, version, false))
		}
		name, version = "", ""
	}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "[[") {
			commit()
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"`)
		switch strings.TrimSpace(key) {
		case "name":
			name = value
		case "version":
			version = value
		}
	}
	commit()
	if len(deps) == 0 {
		return nil, fmt.Errorf("no package entries found")
	}
	return deps, nil
}

// pipfileLock is the subset of Pipfile.lock needed for the inventory.
type pipfileLock struct {
	Default map[string]struct {
		Version string `json:"version"`
	} `json:"default"`
	Develop map[string]struct {
		Version string `json:"version"`
	} `json:"develop"`
}

// parsePipfileLock extracts pinned packages from Pipfile.lock. Both the
// default and develop sections are inventoried; entries without a pinned
// version ("*") are skipped.
func parsePipfileLock(data []byte) ([]model.Dependency, error) {
	var lock pipfileLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("Pipfile.lock: %w", err)
	}
	var deps []model.Dependency
	add := func(entries map[string]struct {
		Version string `json:"version"`
	}) {
		for name, meta := range entries {
			version := strings.TrimLeft(meta.Version, "=~<>!^ ")
			if version == "" || version == "*" {
				continue
			}
			deps = append(deps, dependency(model.EcosystemPyPI, name, version, true))
		}
	}
	add(lock.Default)
	add(lock.Develop)
	return deps, nil
}

// pyprojectName matches the left side of a TOML dependency declaration.
var pyprojectName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// parsePyprojectDirect extracts the direct dependency names declared in
// pyproject.toml. It understands PEP 621 ([project] with a
// "dependencies = [...]" list), [project.dependencies] and poetry's
// [tool.poetry.dependencies] per-name lines.
func parsePyprojectDirect(data []byte) (map[string]bool, error) {
	names := make(map[string]bool)
	mode := "" // "project", "project-deps", "poetry-deps" or ""
	inList := false
	addItems := func(value string) {
		for _, item := range strings.Split(value, ",") {
			if name := pyprojectItemName(item); name != "" {
				names[name] = true
			}
		}
	}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			switch line {
			case "[project]":
				mode = "project"
			case "[project.dependencies]":
				mode = "project-deps"
			case "[tool.poetry.dependencies]":
				mode = "poetry-deps"
			default:
				mode = ""
			}
			inList = false
			continue
		}
		if mode == "" {
			continue
		}
		if inList {
			addItems(line)
			if strings.Contains(line, "]") {
				inList = false
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		if mode == "project" {
			if key == "dependencies" && strings.Contains(value, "[") {
				addItems(value)
				if !strings.Contains(value, "]") {
					inList = true
				}
			}
			continue
		}
		if key == "" || key == "python" || !pyprojectName.MatchString(key) {
			continue
		}
		names[key] = true
	}
	return names, nil
}

// pyprojectItemName extracts the package name from a PEP 621 dependency item
// such as "requests[security]>=2.31" or "idna>=3".
func pyprojectItemName(item string) string {
	item = strings.TrimSpace(item)
	item = strings.Trim(item, `"'[],`)
	if idx := strings.IndexAny(item, "=<>~;("); idx >= 0 {
		item = item[:idx]
	}
	item = strings.TrimSpace(item)
	if item == "" || item == "python" || !pyprojectName.MatchString(item) {
		return ""
	}
	return item
}
