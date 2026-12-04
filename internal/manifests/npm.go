package manifests

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/rastor-sec/engine/internal/model"
)

// semverLikeRe matches version strings that start with a numeric semver triple.
var semverLikeRe = regexp.MustCompile(`^\d+\.\d+\.\d+`)

// semverLike reports whether v looks like a concrete semver version.
func semverLike(v string) bool { return semverLikeRe.MatchString(v) }

// packageJSON is the subset of package.json needed to classify direct
// dependencies. Installed versions come from lockfiles, not from here.
type packageJSON struct {
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
}

// parsePackageJSON extracts the names of direct dependencies.
func parsePackageJSON(data []byte) (map[string]bool, error) {
	var manifest packageJSON
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, fmt.Errorf("package.json: %w", err)
	}
	names := make(map[string]bool, len(manifest.Dependencies)+len(manifest.DevDependencies))
	for name := range manifest.Dependencies {
		names[name] = true
	}
	for name := range manifest.DevDependencies {
		names[name] = true
	}
	return names, nil
}

// packageLock is the subset of package-lock.json (lockfile schema v1-v3).
type packageLock struct {
	LockfileVersion int                       `json:"lockfileVersion"`
	Packages        map[string]lockPackage    `json:"packages"`
	Dependencies    map[string]lockDependency `json:"dependencies"`
}

type lockPackage struct {
	Version string `json:"version"`
	// Dependencies lists the direct child package names of this install path.
	Dependencies map[string]string `json:"dependencies"`
}

type lockDependency struct {
	Version      string                    `json:"version"`
	Dependencies map[string]lockDependency `json:"dependencies"`
}

// parsePackageLock extracts resolved dependencies from package-lock.json.
//
// Lockfile v2/v3 stores a flat "packages" map keyed by install path; v1 stores
// a nested "dependencies" tree. Both are handled.
func parsePackageLock(data []byte) ([]model.Dependency, error) {
	var lock packageLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("package-lock.json: %w", err)
	}
	// "name@version" is the install path segment for npm packages.
	nameFromPath := func(key string) (string, bool) {
		idx := strings.LastIndex(key, "node_modules/")
		if idx < 0 {
			return "", false
		}
		name := key[idx+len("node_modules/"):]
		if name == "" || name == ".bin" {
			return "", false
		}
		return name, true
	}

	var deps []model.Dependency
	if lock.LockfileVersion >= 2 && len(lock.Packages) > 0 {
		for key, meta := range lock.Packages {
			if key == "" || meta.Version == "" {
				continue // the root project entry or unresolved links
			}
			name, ok := nameFromPath(key)
			if !ok {
				continue
			}
			direct := strings.Count(key, "node_modules/") == 1
			deps = append(deps, dependency(model.EcosystemNPM, name, meta.Version, direct))
		}
		return deps, nil
	}

	var walk func(entries map[string]lockDependency, direct bool)
	walk = func(entries map[string]lockDependency, direct bool) {
		for name, meta := range entries {
			if meta.Version != "" {
				deps = append(deps, dependency(model.EcosystemNPM, name, meta.Version, direct))
			}
			if len(meta.Dependencies) > 0 {
				walk(meta.Dependencies, false)
			}
		}
	}
	walk(lock.Dependencies, true)
	return deps, nil
}

// parseYarnLock extracts resolved dependencies from a yarn.lock file (v1 and
// Yarn Berry v2+).
//
// yarn.lock is a block format: one or more "name@range" specifiers followed by
// indented fields, of which "version" (v1) or "version:" (Berry) is the
// resolved version. Direct flags are applied later from package.json files.
func parseYarnLock(data []byte) ([]model.Dependency, error) {
	lines := strings.Split(string(data), "\n")
	var deps []model.Dependency
	var pendingNames []string
	for _, raw := range lines {
		line := strings.TrimRight(raw, " \t")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			pendingNames = nil
			continue
		}
		if version, ok := yarnVersionField(trimmed); ok {
			if len(pendingNames) == 0 {
				continue
			}
			for _, name := range pendingNames {
				deps = append(deps, dependency(model.EcosystemNPM, name, version, false))
			}
			pendingNames = nil
			continue
		}
		if strings.HasSuffix(trimmed, ":") && !strings.HasPrefix(trimmed, "!") {
			// Block header: one or more "name@range" specifiers separated by ", ".
			// Berry specifiers look like "lodash@npm:^4.17.0"; the package name is
			// everything before the protocol separator.
			header := strings.TrimSuffix(trimmed, ":")
			pendingNames = pendingNames[:0]
			seen := make(map[string]bool, 2)
			for _, spec := range strings.Split(header, ", ") {
				spec = strings.TrimSpace(spec)
				name := yarnSpecName(spec)
				if name != "" && !seen[name] {
					seen[name] = true
					pendingNames = append(pendingNames, name)
				}
			}
			continue
		}
	}
	return deps, nil
}

// yarnVersionField extracts the resolved version from a "version <v>" (v1) or
// "version: <v>" (Berry) field line.
func yarnVersionField(line string) (string, bool) {
	var rest string
	switch {
	case strings.HasPrefix(line, "version "):
		rest = strings.TrimSpace(strings.TrimPrefix(line, "version "))
	case strings.HasPrefix(line, "version:"):
		rest = strings.TrimSpace(strings.TrimPrefix(line, "version:"))
	default:
		return "", false
	}
	version := strings.Trim(rest, `"`)
	return version, version != ""
}

// yarnSpecName extracts the package name from a yarn.lock specifier.
func yarnSpecName(spec string) string {
	spec = strings.Trim(spec, `"`)
	if protocol := strings.Index(spec, "@npm:"); protocol >= 0 {
		return spec[:protocol]
	}
	at := strings.LastIndex(spec, "@")
	if at <= 0 {
		return ""
	}
	return spec[:at]
}

// parsePNPMLock extracts resolved dependencies from a pnpm-lock.yaml file.
//
// pnpm lockfiles list packages under a "packages" (v6-v8) or "snapshots" (v9)
// section as "/name@version" or "/@scope/name@version" entries. Virtual-store
// suffixes such as "(react@18.2.0)" are stripped.
func parsePNPMLock(data []byte) ([]model.Dependency, error) {
	lines := strings.Split(string(data), "\n")
	inSection := false
	var deps []model.Dependency
	for _, raw := range lines {
		line := strings.TrimRight(raw, " \t")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if !strings.HasPrefix(line, " ") {
			// Top-level key: enter a dependency section only when it contains
			// resolved package entries.
			inSection = trimmed == "packages:" || trimmed == "snapshots:"
			continue
		}
		if !inSection || !strings.HasSuffix(trimmed, ":") {
			continue
		}
		entry := strings.TrimSuffix(trimmed, ":")
		if !strings.HasPrefix(entry, "/") {
			continue
		}
		entry = strings.TrimPrefix(entry, "/")
		// Strip peer/virtual-store suffixes: "name@1.2.3(react@18.2.0)".
		if idx := strings.Index(entry, "("); idx >= 0 {
			entry = entry[:idx]
		}
		at := strings.LastIndex(entry, "@")
		if at <= 0 || at == len(entry)-1 {
			continue
		}
		name := entry[:at]
		version := entry[at+1:]
		if !semverLike(version) {
			continue
		}
		deps = append(deps, dependency(model.EcosystemNPM, name, version, false))
	}
	return deps, nil
}

func dependency(eco model.Ecosystem, name, version string, direct bool) model.Dependency {
	return model.Dependency{
		Ecosystem: eco,
		Name:      name,
		Version:   version,
		Direct:    direct,
		PURL:      PURL(eco, name, version),
	}
}

// SortDependencies orders dependencies by ecosystem, name and version.
func SortDependencies(deps []model.Dependency) {
	sort.Slice(deps, func(i, j int) bool {
		if deps[i].Ecosystem != deps[j].Ecosystem {
			return deps[i].Ecosystem < deps[j].Ecosystem
		}
		if deps[i].Name != deps[j].Name {
			return deps[i].Name < deps[j].Name
		}
		return deps[i].Version < deps[j].Version
	})
}
