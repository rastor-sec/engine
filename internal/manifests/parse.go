package manifests

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/rastor-sec/engine/internal/model"
)

// Warning describes a manifest that could not be parsed. Warnings are returned
// to the caller instead of being silently discarded.
type Warning struct {
	Path string
	Err  string
}

// Analyze inventories the repository rooted at root.
//
// The inventory is the union of every supported manifest in the tree. Files
// larger than maxFileBytes are reported as warnings and skipped. A malformed
// manifest never aborts the analysis: it is reported in the warnings slice and
// marks the inventory incomplete so the caller cannot present the scan as
// "clean". excludes are relative path prefixes to skip.
func Analyze(root string, excludes []string, maxFileBytes int64) (model.Inventory, []Warning, error) {
	sources, problems, err := DiscoverWithCoverage(root, excludes)
	if err != nil {
		return model.Inventory{}, nil, err
	}

	inventory := model.Inventory{
		Path:         root,
		GeneratedAt:  time.Now().UTC(),
		Manifests:    make([]string, 0, len(sources)),
		Dependencies: nil,
		Coverage: model.Coverage{
			ManifestsDiscovered: len(sources),
		},
	}
	coverage := &inventory.Coverage
	var warnings []Warning
	for _, problem := range problems {
		coverage.AddReason(problem)
	}
	if len(sources) == 0 {
		coverage.AddReason("no supported manifests found; the repository was not inventoried")
	}

	// Read every manifest once, honoring the size limit.
	contents := make(map[string][]byte, len(sources))
	for _, source := range sources {
		info, err := os.Stat(filepath.Join(root, source.Path))
		if err != nil {
			warnings = append(warnings, Warning{Path: source.Path, Err: err.Error()})
			coverage.ManifestsSkipped++
			coverage.AddReason(fmt.Sprintf("%s: %s", source.Path, err))
			continue
		}
		if maxFileBytes > 0 && info.Size() > maxFileBytes {
			warnings = append(warnings, Warning{Path: source.Path, Err: fmt.Sprintf("file exceeds %d bytes", maxFileBytes)})
			coverage.ManifestsSkipped++
			coverage.AddReason(fmt.Sprintf("%s: file exceeds %d bytes", source.Path, maxFileBytes))
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, source.Path))
		if err != nil {
			warnings = append(warnings, Warning{Path: source.Path, Err: err.Error()})
			coverage.ManifestsSkipped++
			coverage.AddReason(fmt.Sprintf("%s: %s", source.Path, err))
			continue
		}
		contents[source.Path] = data
		inventory.Manifests = append(inventory.Manifests, source.Path)
	}

	// Direct dependency scopes per directory, used to classify npm resolutions.
	directByDir := make(map[string]map[string]model.DependencyScope)
	// Local npm declarations (file:, link:, workspace:, git) are not expected
	// to resolve from a registry.
	localByDir := make(map[string]map[string]bool)
	// Direct Python dependency names per directory, declared in pyproject.toml.
	directPyDirs := make(map[string]map[string]bool)
	// Directories with a go.mod: their go.sum is a checksum log for the whole
	// module graph, including versions that are not selected, so it must not be
	// used as an inventory source there.
	goModDirs := make(map[string]bool)
	// Directories that contain a lockfile. A declaration is resolved by the
	// closest lockfile at or above its own directory, so a nested project's
	// lockfile cannot accidentally satisfy a parent project's declaration.
	npmLockfileDirs := make(map[string]bool)
	pyLockfileDirs := make(map[string]bool)
	// Package names each lockfile resolved, used to detect stale or partial
	// lockfiles instead of trusting their presence.
	npmResolved := make(map[string]map[string]bool)
	pyResolved := make(map[string]map[string]bool)
	for _, source := range sources {
		data, ok := contents[source.Path]
		if !ok {
			continue
		}
		switch source.Kind {
		case KindGoMod:
			goModDirs[manifestDir(source.Path)] = true
		case KindPackageLock, KindPNPMLock, KindYarnLock:
			npmLockfileDirs[manifestDir(source.Path)] = true
		case KindPoetryLock, KindUVLock, KindPipfileLock, KindRequirementsTxt:
			pyLockfileDirs[manifestDir(source.Path)] = true
		case KindPackageJSON:
			scopes, local, err := parsePackageJSON(data)
			if err != nil {
				warnings = append(warnings, Warning{Path: source.Path, Err: err.Error()})
				coverage.ManifestsFailed++
				coverage.AddReason(fmt.Sprintf("%s: %s", source.Path, err))
				continue
			}
			coverage.ManifestsParsed++
			directByDir[manifestDir(source.Path)] = scopes
			localByDir[manifestDir(source.Path)] = local
		case KindPyproject:
			names, err := parsePyprojectDirect(data)
			if err != nil {
				warnings = append(warnings, Warning{Path: source.Path, Err: err.Error()})
				coverage.ManifestsFailed++
				coverage.AddReason(fmt.Sprintf("%s: %s", source.Path, err))
				continue
			}
			coverage.ManifestsParsed++
			if len(names) > 0 {
				directPyDirs[manifestDir(source.Path)] = names
			}
		case KindPipfile:
			names, err := parsePipfileDirect(data)
			if err != nil {
				warnings = append(warnings, Warning{Path: source.Path, Err: err.Error()})
				coverage.ManifestsFailed++
				coverage.AddReason(fmt.Sprintf("%s: %s", source.Path, err))
				continue
			}
			coverage.ManifestsParsed++
			if len(names) > 0 {
				directPyDirs[manifestDir(source.Path)] = names
			}
		}
	}

	// A manifest that declares dependencies without a lockfile leaves their
	// resolved versions unknown. Reporting zero dependencies would look clean,
	// so record the gap instead.
	for dir, scopes := range directByDir {
		if len(scopes) == 0 {
			continue
		}
		local := localByDir[dir]
		registry := false
		for name := range scopes {
			if !local[name] {
				registry = true
				break
			}
		}
		if !registry {
			continue // only local links: there is no registry version to resolve
		}
		if !hasLockfile(sources, dir, KindPackageLock, KindPNPMLock, KindYarnLock) {
			coverage.AddReason(fmt.Sprintf("%s: package.json declares dependencies but no npm lockfile resolves their versions", filepath.ToSlash(filepath.Join(dir, "package.json"))))
		}
	}
	for dir, names := range directPyDirs {
		if len(names) == 0 {
			continue
		}
		if !hasLockfile(sources, dir, KindPoetryLock, KindUVLock, KindPipfileLock, KindRequirementsTxt) {
			coverage.AddReason(fmt.Sprintf("%s: pyproject.toml declares dependencies but no lockfile resolves their versions", filepath.ToSlash(filepath.Join(dir, "pyproject.toml"))))
		}
	}

	var all []model.Dependency
	var allEdges []model.DependencyEdge
	for _, source := range sources {
		if source.Kind == KindPackageJSON || source.Kind == KindPyproject || source.Kind == KindPipfile {
			continue // only used to classify direct dependencies
		}
		if source.Kind == KindGoSum && goModDirs[manifestDir(source.Path)] {
			// go.mod is authoritative for selected versions. The checksum log
			// was read successfully, so it counts as covered.
			coverage.ManifestsParsed++
			continue
		}
		data, ok := contents[source.Path]
		if !ok {
			continue
		}
		deps, notes, err := parseSourceDetailed(source, data)
		if err != nil {
			warnings = append(warnings, Warning{Path: source.Path, Err: err.Error()})
			coverage.ManifestsFailed++
			coverage.AddReason(fmt.Sprintf("%s: %s", source.Path, err))
			continue
		}
		coverage.ManifestsParsed++
		lockDir := manifestDir(source.Path)
		for _, dep := range deps {
			switch dep.Ecosystem {
			case model.EcosystemNPM:
				if npmResolved[lockDir] == nil {
					npmResolved[lockDir] = make(map[string]bool)
				}
				npmResolved[lockDir][dep.Name] = true
			case model.EcosystemPyPI:
				if pyResolved[lockDir] == nil {
					pyResolved[lockDir] = make(map[string]bool)
				}
				pyResolved[lockDir][normalizePyPIName(dep.Name)] = true
			}
		}
		for _, note := range notes {
			coverage.AddReason(fmt.Sprintf("%s: %s", source.Path, note))
		}
		if len(deps) == 0 && isLockfile(source.Kind) {
			coverage.AddReason(fmt.Sprintf("%s: no dependencies found", source.Path))
		}
		if edges, err := extractEdges(source, data); err == nil {
			allEdges = append(allEdges, edges...)
		} else {
			warnings = append(warnings, Warning{Path: source.Path, Err: err.Error()})
			coverage.AddReason(fmt.Sprintf("%s: dependency graph unavailable: %s", source.Path, err))
		}
		if source.Kind == KindRequirementsTxt && isDevRequirements(source.Path) {
			for i := range deps {
				deps[i].Scope = model.MergeScope(deps[i].Scope, model.ScopeDevelopment)
			}
		}
		for i := range deps {
			deps[i].FilePath = source.Path
			dir := manifestDir(source.Path)
			if deps[i].Ecosystem == model.EcosystemNPM {
				// When the project declares its dependencies in package.json files,
				// those declarations are authoritative: lockfile entries not
				// declared anywhere are transitive. Workspace members (package.json
				// in subdirectories) count for the workspace lockfile, so monorepos
				// classify correctly.
				if scopes := subtreeScopes(directByDir, dir, npmLockfileDirs); scopes != nil {
					if scope, declared := scopes[deps[i].Name]; declared {
						deps[i].Direct = true
						deps[i].Scope = model.MergeScope(deps[i].Scope, scope)
					} else {
						deps[i].Direct = false
					}
				}
			}
			if deps[i].Ecosystem == model.EcosystemPyPI && source.Kind != KindRequirementsTxt {
				// poetry.lock, uv.lock and Pipfile.lock do not mark direct
				// dependencies: pyproject.toml (or the Pipfile) decides.
				if names := subtreeNames(directPyDirs, dir, pyLockfileDirs); names != nil {
					deps[i].Direct = names[normalizePyPIName(deps[i].Name)]
				}
			}
		}
		all = append(all, deps...)
	}

	inventory.Dependencies = dedupe(all)
	SortDependencies(inventory.Dependencies)
	inventory.Edges = normalizeEdges(allEdges, inventory.Dependencies)

	// A declared dependency that its lockfile did not resolve is a hole in the
	// inventory. Existence of a lockfile alone is not enough: it may be stale
	// or cover only part of the workspace. The closest lockfile at or above the
	// declaring directory is the only one that can vouch for it.
	for dir, scopes := range directByDir {
		owner, covered := nearestAncestorDir(npmLockfileDirs, dir)
		if !covered {
			continue // the missing lockfile was already reported above
		}
		local := localByDir[dir]
		resolved := npmResolved[owner]
		names := make([]string, 0, len(scopes))
		for name := range scopes {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if local[name] || resolved[name] {
				continue
			}
			coverage.AddReason(fmt.Sprintf("%s: declared dependency %q was not resolved by its lockfile",
				filepath.ToSlash(filepath.Join(dir, "package.json")), name))
		}
	}
	for dir, names := range directPyDirs {
		owner, covered := nearestAncestorDir(pyLockfileDirs, dir)
		if !covered {
			continue // the missing lockfile was already reported above
		}
		resolved := pyResolved[owner]
		sorted := make([]string, 0, len(names))
		for name := range names {
			sorted = append(sorted, name)
		}
		sort.Strings(sorted)
		for _, name := range sorted {
			if resolved[normalizePyPIName(name)] {
				continue
			}
			coverage.AddReason(fmt.Sprintf("%s: declared dependency %q was not resolved by its lockfile",
				filepath.ToSlash(filepath.Join(dir, "pyproject.toml")), name))
		}
	}

	coverage.Dependencies = len(inventory.Dependencies)
	for _, dep := range inventory.Dependencies {
		if dep.Direct {
			coverage.DirectDependencies++
		}
	}
	coverage.Finalize()
	return inventory, warnings, nil
}

// hasLockfile reports whether a lockfile of one of the given kinds exists in
// dir or one of its ancestors. A root lockfile covers workspace members.
func hasLockfile(sources []Source, dir string, kinds ...Kind) bool {
	dir = strings.TrimSuffix(filepath.ToSlash(dir), "/")
	for _, source := range sources {
		matched := false
		for _, kind := range kinds {
			if source.Kind == kind {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		sourceDir := strings.TrimSuffix(filepath.ToSlash(filepath.Dir(source.Path)), "/")
		// The repository root (".") is an ancestor of every workspace member.
		if sourceDir == "." || sourceDir == "" || sourceDir == dir || strings.HasPrefix(dir, sourceDir+"/") {
			return true
		}
	}
	return false
}

// isDevRequirements reports whether a requirements file is conventionally a
// development/test dependency list. The convention is common enough to justify
// down-weighting, but the dependency is never hidden.
func isDevRequirements(path string) bool {
	name := strings.ToLower(filepath.Base(path))
	return strings.Contains(name, "dev") || strings.Contains(name, "test")
}

// isLockfile reports whether a manifest resolves concrete versions. A lockfile
// that parses but yields zero packages is treated as incomplete rather than as
// a clean project.
func isLockfile(kind Kind) bool {
	switch kind {
	case KindPackageLock, KindPNPMLock, KindYarnLock, KindPoetryLock, KindUVLock, KindPipfileLock:
		return true
	}
	return false
}

// subtreeScopes merges the direct dependency scopes declared in dir and the
// subdirectories it owns. A root lockfile in a monorepo therefore sees every
// workspace member's direct dependencies, while a nested project with its own
// lockfile is classified by that lockfile and excluded from its parent.
func subtreeScopes(directByDir map[string]map[string]model.DependencyScope, dir string, lockfileDirs map[string]bool) map[string]model.DependencyScope {
	dir = strings.TrimSuffix(filepath.ToSlash(dir), "/")
	merged := make(map[string]model.DependencyScope)
	found := false
	for d, scopes := range directByDir {
		if owner, ok := nearestAncestorDir(lockfileDirs, d); !ok || owner != dir {
			continue
		}
		found = true
		for name, scope := range scopes {
			merged[name] = model.MergeScope(merged[name], scope)
		}
	}
	if !found {
		return nil
	}
	return merged
}

// subtreeNames is the PyPI counterpart of subtreeScopes.
func subtreeNames(directByDir map[string]map[string]bool, dir string, lockfileDirs map[string]bool) map[string]bool {
	dir = strings.TrimSuffix(filepath.ToSlash(dir), "/")
	merged := make(map[string]bool)
	found := false
	for d, names := range directByDir {
		if owner, ok := nearestAncestorDir(lockfileDirs, d); !ok || owner != dir {
			continue
		}
		found = true
		for name := range names {
			merged[name] = true
		}
	}
	if !found {
		return nil
	}
	return merged
}

// manifestDir returns the slash-separated directory of a manifest, relative to
// the repository root ("." for the root). Manifest maps must use one
// representation on every platform.
func manifestDir(manifestPath string) string {
	dir := strings.TrimSuffix(filepath.ToSlash(filepath.Dir(manifestPath)), "/")
	if dir == "" {
		return "."
	}
	return dir
}

// nearestAncestorDir returns the closest directory in dirs that contains dir
// or one of its ancestors. Directories are slash-separated and relative to the
// repository root (".").
func nearestAncestorDir(dirs map[string]bool, dir string) (string, bool) {
	dir = strings.TrimSuffix(filepath.ToSlash(dir), "/")
	if dir == "" {
		dir = "."
	}
	for {
		if dirs[dir] {
			return dir, true
		}
		if dir == "." || dir == "" {
			return "", false
		}
		parent := path.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}

func parseSourceDetailed(source Source, data []byte) ([]model.Dependency, []string, error) {
	switch source.Kind {
	case KindRequirementsTxt:
		return parseRequirementsDetailed(data)
	case KindPipfileLock:
		return parsePipfileLockDetailed(data)
	}
	deps, err := parseSource(source, data)
	return deps, nil, err
}

func parseSource(source Source, data []byte) ([]model.Dependency, error) {
	switch source.Kind {
	case KindPackageLock:
		return parsePackageLock(data)
	case KindPNPMLock:
		return parsePNPMLock(data)
	case KindYarnLock:
		return parseYarnLock(data)
	case KindGoMod:
		return parseGoMod(data)
	case KindGoSum:
		return parseGoSum(data)
	case KindRequirementsTxt:
		return parseRequirements(data)
	case KindPoetryLock:
		return parseTomlPackageLock(data)
	case KindUVLock:
		return parseTomlPackageLock(data)
	case KindPipfileLock:
		return parsePipfileLock(data)
	}
	return nil, fmt.Errorf("unsupported manifest kind %q", source.Kind)
}

// dedupe merges dependencies that appear in multiple manifests (for example a
// module required in go.mod and checksummed in go.sum). The merged entry keeps
// the direct classification when any source classified it as direct and
// combines production/development scopes conservatively.
func dedupe(deps []model.Dependency) []model.Dependency {
	merged := make(map[string]model.Dependency, len(deps))
	order := make([]string, 0, len(deps))
	for _, dep := range deps {
		key := string(dep.Ecosystem) + "|" + dep.Name + "|" + dep.Version
		if existing, ok := merged[key]; ok {
			existing.Direct = existing.Direct || dep.Direct
			existing.Scope = model.MergeScope(existing.Scope, dep.Scope)
			merged[key] = existing
			continue
		}
		merged[key] = dep
		order = append(order, key)
	}
	out := make([]model.Dependency, 0, len(order))
	for _, key := range order {
		out = append(out, merged[key])
	}
	return out
}
