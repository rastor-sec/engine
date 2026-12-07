package manifests

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/rastor-sec/engine/internal/model"
)

// requirementLine matches "package==version" and "package===version" entries,
// allowing extras such as "requests[security]==2.31.0" and trailing comments.
var requirementLine = regexp.MustCompile(`^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*(?:===|==)\s*(\d+(?:\.\d+)*(?:[a-z0-9.+-]*)?)`)

// requirementName matches the distribution name at the start of a requirement
// line, used to report ranges that cannot be inventoried.
var requirementName = regexp.MustCompile(`^([A-Za-z0-9_.-]+)`)

// parseRequirements extracts pinned packages from a pip requirements file.
//
// Only pinned dependencies (== / ===) can be inventoried reliably; ranges and
// environment markers are reported as coverage limitations by
// parseRequirementsDetailed.
func parseRequirements(data []byte) ([]model.Dependency, error) {
	deps, _, err := parseRequirementsDetailed(data)
	return deps, err
}

// parseRequirementsDetailed extracts pinned dependencies and returns notes for
// requirement lines that could not be resolved. Silent omission of a range such
// as "django>=4.2" would make the inventory look complete when it is not.
func parseRequirementsDetailed(data []byte) ([]model.Dependency, []string, error) {
	var deps []model.Dependency
	var notes []string
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "-r ") || strings.HasPrefix(line, "--requirement") {
			notes = append(notes, "included requirements file not followed")
			continue
		}
		if strings.HasPrefix(line, "-") {
			continue
		}
		// Strip inline comments.
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = line[:idx]
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "git+") {
			notes = append(notes, fmt.Sprintf("URL requirement %q omitted", line))
			continue
		}
		matches := requirementLine.FindStringSubmatch(line)
		if matches == nil {
			if name := requirementName.FindString(line); name != "" {
				notes = append(notes, fmt.Sprintf("unpinned requirement %q omitted; pin it with == for a reliable inventory", name))
			}
			continue
		}
		deps = append(deps, dependency(model.EcosystemPyPI, matches[1], matches[2], true))
	}
	return deps, notes, nil
}

// normalizePyPIName applies PEP 503 normalization so declarations such as
// "PyYAML" or "zope.interface" match their lockfile entries.
func normalizePyPIName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.ReplaceAll(name, "_", "-")
	name = strings.ReplaceAll(name, ".", "-")
	for strings.Contains(name, "--") {
		name = strings.ReplaceAll(name, "--", "-")
	}
	return name
}

// parseTomlPackageLock extracts resolved packages from poetry.lock and uv.lock.
// Both formats list one [[package]] block per resolved distribution with
// `name = "..."` and `version = "..."` fields.
func parseTomlPackageLock(data []byte) ([]model.Dependency, error) {
	var deps []model.Dependency
	name, version, category := "", "", ""
	commit := func() {
		if name != "" && version != "" {
			dep := dependency(model.EcosystemPyPI, name, version, false)
			if strings.EqualFold(category, "dev") {
				dep.Scope = model.ScopeDevelopment
			}
			deps = append(deps, dep)
		}
		name, version, category = "", "", ""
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
		case "category":
			category = value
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

// parsePipfileDirect extracts the direct dependency names declared in a
// Pipfile. Pipfile.lock contains the whole resolved graph, so without the
// Pipfile there is no way to tell direct dependencies from transitive ones.
func parsePipfileDirect(data []byte) (map[string]bool, error) {
	names := make(map[string]bool)
	section := ""
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			switch line {
			case "[packages]":
				section = "packages"
			case "[dev-packages]":
				section = "dev"
			default:
				section = ""
			}
			continue
		}
		if section == "" {
			continue
		}
		key, _, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.Trim(strings.TrimSpace(key), `"'`)
		if key == "" {
			continue
		}
		names[normalizePyPIName(key)] = true
	}
	return names, nil
}

// parsePipfileLock extracts pinned packages from Pipfile.lock. Both the
// default and develop sections are inventoried; direct flags are applied later
// from the Pipfile.
func parsePipfileLock(data []byte) ([]model.Dependency, error) {
	deps, _, err := parsePipfileLockDetailed(data)
	return deps, err
}

// parsePipfileLockDetailed also reports entries that could not be inventoried.
// Pipfile.lock normally pins every version with "=="; an entry without that
// pin (a VCS reference, a local path or "*") has no registry version, and
// silently dropping it would make the inventory look complete.
func parsePipfileLockDetailed(data []byte) ([]model.Dependency, []string, error) {
	var lock pipfileLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, nil, fmt.Errorf("Pipfile.lock: %w", err)
	}
	var deps []model.Dependency
	var notes []string
	add := func(entries map[string]struct {
		Version string `json:"version"`
	}, scope model.DependencyScope) {
		names := make([]string, 0, len(entries))
		for name := range entries {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			raw := entries[name].Version
			version := strings.TrimSpace(raw)
			switch {
			case strings.HasPrefix(version, "==="):
				version = strings.TrimSpace(strings.TrimPrefix(version, "==="))
			case strings.HasPrefix(version, "=="):
				version = strings.TrimSpace(strings.TrimPrefix(version, "=="))
			default:
				notes = append(notes, fmt.Sprintf("dependency %q has no pinned registry version (%q); it was not inventoried", name, raw))
				continue
			}
			if version == "" || strings.ContainsAny(version, "*<>=~!^, ") {
				notes = append(notes, fmt.Sprintf("dependency %q has no pinned registry version (%q); it was not inventoried", name, raw))
				continue
			}
			dep := dependency(model.EcosystemPyPI, name, version, false)
			dep.Scope = scope
			deps = append(deps, dep)
		}
	}
	add(lock.Default, model.ScopeProduction)
	add(lock.Develop, model.ScopeDevelopment)
	return deps, notes, nil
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
	listDepth := 0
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
			switch {
			case line == "[project]":
				mode = "project"
			case line == "[project.dependencies]":
				mode = "project-deps"
			case line == "[tool.poetry.dependencies]",
				line == "[tool.poetry.dev-dependencies]",
				strings.HasPrefix(line, "[tool.poetry.group.") && strings.HasSuffix(line, ".dependencies]"):
				mode = "poetry-deps"
			default:
				mode = ""
			}
			inList = false
			listDepth = 0
			continue
		}
		if mode == "" {
			continue
		}
		if inList {
			addItems(line)
			// Extras such as "requests[security]" contain brackets inside a
			// quoted item, so track the array nesting depth instead of
			// stopping at the first "]".
			listDepth += strings.Count(line, "[") - strings.Count(line, "]")
			if listDepth <= 0 {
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
				listDepth = strings.Count(value, "[") - strings.Count(value, "]")
				if listDepth > 0 {
					inList = true
				}
			}
			continue
		}
		if key == "" || key == "python" || !pyprojectName.MatchString(key) {
			continue
		}
		names[normalizePyPIName(key)] = true
	}
	return names, nil
}

// pyprojectItemName extracts the package name from a PEP 621 dependency item
// such as "requests[security]>=2.31", "idna>=3" or
// "importlib-metadata>=6; python_version < '3.10'". Extras and markers are
// stripped before matching the distribution name.
func pyprojectItemName(item string) string {
	item = strings.TrimSpace(item)
	item = strings.Trim(item, `"'[],`)
	if idx := strings.IndexAny(item, "[=<>~!; ( \t"); idx >= 0 {
		item = item[:idx]
	}
	item = strings.TrimSpace(item)
	if item == "" || item == "python" || !pyprojectName.MatchString(item) {
		return ""
	}
	return normalizePyPIName(item)
}
