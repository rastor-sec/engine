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

// registrableVersion reports whether a version can be queried in a public
// registry. Local paths, git references, workspace protocols and ranges are
// not concrete registry versions.
func registrableVersion(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || v == "*" {
		return false
	}
	lower := strings.ToLower(v)
	for _, prefix := range []string{
		"file:", "link:", "workspace:", "portal:", "patch:", "catalog:",
		"git+", "git:", "github:", "http:", "https:", "npm:",
	} {
		if strings.HasPrefix(lower, prefix) {
			return false
		}
	}
	if strings.HasPrefix(v, "^") || strings.HasPrefix(v, "~") ||
		strings.HasPrefix(v, ">") || strings.HasPrefix(v, "<") || strings.HasPrefix(v, "=") {
		return false
	}
	return semverLike(v) || (len(v) > 1 && v[0] == 'v' && v[1] >= '0' && v[1] <= '9')
}

// registryResolved reports whether a lockfile "resolved" field points at a
// registry tarball. Local links, git checkouts and workspace protocols are not
// registry packages and must not be queried against OSV.
func registryResolved(resolved string) bool {
	if resolved == "" {
		return true
	}
	lower := strings.ToLower(resolved)
	for _, prefix := range []string{
		"file:", "link:", "workspace:", "portal:", "patch:",
		"git+", "git:", "github:", "ssh:",
	} {
		if strings.HasPrefix(lower, prefix) {
			return false
		}
	}
	return true
}

// packageJSON is the subset of package.json needed to classify direct
// dependencies. Installed versions come from lockfiles, not from here.
type packageJSON struct {
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
}

// parsePackageJSON extracts the direct dependencies and their scopes.
// Production declarations win over development declarations. The second map
// marks dependencies that point at local paths or git checkouts, which have no
// registry version and therefore cannot be expected in a lockfile inventory.
func parsePackageJSON(data []byte) (map[string]model.DependencyScope, map[string]bool, error) {
	var manifest packageJSON
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, nil, fmt.Errorf("package.json: %w", err)
	}
	scopes := make(map[string]model.DependencyScope, len(manifest.Dependencies)+len(manifest.DevDependencies))
	local := make(map[string]bool)
	record := func(name, spec string, scope model.DependencyScope) {
		scopes[name] = scope
		if !registrySpec(spec) {
			local[name] = true
		}
	}
	for name, spec := range manifest.Dependencies {
		record(name, spec, model.ScopeProduction)
	}
	for name, spec := range manifest.OptionalDependencies {
		record(name, spec, model.ScopeProduction)
	}
	for name, spec := range manifest.DevDependencies {
		if _, exists := scopes[name]; !exists {
			record(name, spec, model.ScopeDevelopment)
		}
	}
	return scopes, local, nil
}

// registrySpec reports whether a package.json specifier refers to a package
// that can be resolved from a registry. Ranges are registry specs; file, link,
// workspace, git and URL references are not.
func registrySpec(spec string) bool {
	spec = strings.TrimSpace(spec)
	lower := strings.ToLower(spec)
	for _, prefix := range []string{
		"file:", "link:", "workspace:", "portal:", "patch:",
		"git+", "git:", "github:", "http:", "https:", "npm:",
	} {
		if strings.HasPrefix(lower, prefix) {
			return false
		}
	}
	return true
}

// packageLock is the subset of package-lock.json (lockfile schema v1-v3).
type packageLock struct {
	LockfileVersion int                       `json:"lockfileVersion"`
	Packages        map[string]lockPackage    `json:"packages"`
	Dependencies    map[string]lockDependency `json:"dependencies"`
}

type lockPackage struct {
	Version string `json:"version"`
	// Dev marks a package installed only for development. DevOptional marks a
	// package that is both a dev and an optional dependency.
	Dev         bool   `json:"dev"`
	DevOptional bool   `json:"devOptional"`
	Optional    bool   `json:"optional"`
	Link        bool   `json:"link"`
	Resolved    string `json:"resolved"`
	// Dependencies lists the direct child package names of this install path.
	// On the project and workspace entries (keys without node_modules/) these
	// are the dependencies the package.json files declare.
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
}

type lockDependency struct {
	Version      string                    `json:"version"`
	Dev          bool                      `json:"dev"`
	Optional     bool                      `json:"optional"`
	Dependencies map[string]lockDependency `json:"dependencies"`
}

// packageLockDeclarations merges the direct dependency declarations of the
// root project and every workspace member stored in the lockfile. Workspace
// members may hoist their dependencies to the root node_modules, so the
// declaration is matched by name rather than by install path.
func packageLockDeclarations(packages map[string]lockPackage) map[string]model.DependencyScope {
	scopes := make(map[string]model.DependencyScope)
	found := false
	for key, meta := range packages {
		if strings.Contains(key, "node_modules/") {
			continue
		}
		for name := range meta.Dependencies {
			scopes[name] = model.MergeScope(scopes[name], model.ScopeProduction)
			found = true
		}
		for name := range meta.OptionalDependencies {
			scopes[name] = model.MergeScope(scopes[name], model.ScopeProduction)
			found = true
		}
		for name := range meta.DevDependencies {
			if _, exists := scopes[name]; !exists {
				scopes[name] = model.ScopeDevelopment
			}
			found = true
		}
	}
	if !found {
		return nil
	}
	return scopes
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
		// The root and workspace entries declare their direct dependencies.
		// Without a package.json these declarations are the only trustworthy
		// source of directness: hoisted transitive packages live at the top
		// level too, so install-path depth alone would mark them direct.
		declared := packageLockDeclarations(lock.Packages)
		for key, meta := range lock.Packages {
			if key == "" || meta.Version == "" || meta.Link || !registryResolved(meta.Resolved) {
				continue // the root project, local links or unresolved entries
			}
			name, ok := nameFromPath(key)
			if !ok {
				continue
			}
			direct := strings.Count(key, "node_modules/") == 1
			scope := model.ScopeProduction
			switch {
			case meta.Dev || meta.DevOptional:
				scope = model.ScopeDevelopment
			}
			if len(declared) > 0 {
				declaredScope, ok := declared[name]
				direct = ok
				if ok {
					scope = model.MergeScope(scope, declaredScope)
				}
			}
			dep := dependency(model.EcosystemNPM, name, meta.Version, direct)
			dep.Scope = scope
			deps = append(deps, dep)
		}
		return deps, nil
	}

	var walk func(entries map[string]lockDependency, direct bool)
	walk = func(entries map[string]lockDependency, direct bool) {
		for name, meta := range entries {
			if meta.Version != "" {
				dep := dependency(model.EcosystemNPM, name, meta.Version, direct)
				if meta.Dev {
					dep.Scope = model.ScopeDevelopment
				} else {
					dep.Scope = model.ScopeProduction
				}
				deps = append(deps, dep)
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
	lower := strings.ToLower(spec)
	for _, protocol := range []string{"@workspace:", "@link:", "@file:", "@portal:", "@patch:"} {
		if strings.Contains(lower, protocol) {
			return ""
		}
	}
	if protocol := strings.Index(spec, "@npm:"); protocol >= 0 {
		return spec[:protocol]
	}
	at := strings.LastIndex(spec, "@")
	if at <= 0 {
		return ""
	}
	return spec[:at]
}

func dependency(eco model.Ecosystem, name, version string, direct bool) model.Dependency {
	if eco == model.EcosystemPyPI {
		// PyPI names are case-insensitive and PEP 503-normalized. Using one
		// canonical spelling lets requirements, pyproject and lockfiles dedupe
		// and produces a spec-compliant PURL.
		name = normalizePyPIName(name)
	}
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
