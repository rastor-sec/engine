package manifests

import (
	"fmt"
	"os"
	"path/filepath"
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
// manifest never aborts the analysis: it is reported in the warnings slice so
// the caller can surface it. excludes are relative path prefixes to skip.
func Analyze(root string, excludes []string, maxFileBytes int64) (model.Inventory, []Warning, error) {
	sources, err := Discover(root, excludes)
	if err != nil {
		return model.Inventory{}, nil, err
	}

	inventory := model.Inventory{
		Path:         root,
		GeneratedAt:  time.Now().UTC(),
		Manifests:    make([]string, 0, len(sources)),
		Dependencies: nil,
	}
	var warnings []Warning

	// Read every manifest once, honoring the size limit.
	contents := make(map[string][]byte, len(sources))
	for _, source := range sources {
		info, err := os.Stat(filepath.Join(root, source.Path))
		if err != nil {
			warnings = append(warnings, Warning{Path: source.Path, Err: err.Error()})
			continue
		}
		if maxFileBytes > 0 && info.Size() > maxFileBytes {
			warnings = append(warnings, Warning{Path: source.Path, Err: fmt.Sprintf("file exceeds %d bytes", maxFileBytes)})
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, source.Path))
		if err != nil {
			warnings = append(warnings, Warning{Path: source.Path, Err: err.Error()})
			continue
		}
		contents[source.Path] = data
		inventory.Manifests = append(inventory.Manifests, source.Path)
	}

	// Direct dependency names per directory, used to classify npm resolutions.
	directByDir := make(map[string]map[string]bool)
	// Direct Python dependency names per directory, declared in pyproject.toml.
	directPyDirs := make(map[string]map[string]bool)
	// Directories with a go.mod: their go.sum is a checksum log for the whole
	// module graph, including versions that are not selected, so it must not be
	// used as an inventory source there.
	goModDirs := make(map[string]bool)
	for _, source := range sources {
		switch source.Kind {
		case KindGoMod:
			goModDirs[filepath.Dir(source.Path)] = true
		case KindPackageJSON:
			data, ok := contents[source.Path]
			if !ok {
				continue
			}
			names, err := parsePackageJSON(data)
			if err != nil {
				warnings = append(warnings, Warning{Path: source.Path, Err: err.Error()})
				continue
			}
			directByDir[filepath.Dir(source.Path)] = names
		case KindPyproject:
			data, ok := contents[source.Path]
			if !ok {
				continue
			}
			names, err := parsePyprojectDirect(data)
			if err != nil {
				warnings = append(warnings, Warning{Path: source.Path, Err: err.Error()})
				continue
			}
			if len(names) > 0 {
				directPyDirs[filepath.Dir(source.Path)] = names
			}
		}
	}

	var all []model.Dependency
	var allEdges []model.DependencyEdge
	for _, source := range sources {
		if source.Kind == KindPackageJSON || source.Kind == KindPyproject {
			continue // only used to classify direct dependencies
		}
		if source.Kind == KindGoSum && goModDirs[filepath.Dir(source.Path)] {
			continue // go.mod is authoritative for resolved versions
		}
		data, ok := contents[source.Path]
		if !ok {
			continue
		}
		deps, err := parseSource(source, data)
		if err != nil {
			warnings = append(warnings, Warning{Path: source.Path, Err: err.Error()})
			continue
		}
		if edges, err := extractEdges(source, data); err == nil {
			allEdges = append(allEdges, edges...)
		} else {
			warnings = append(warnings, Warning{Path: source.Path, Err: err.Error()})
		}
		for i := range deps {
			deps[i].FilePath = source.Path
			dir := filepath.Dir(source.Path)
			if deps[i].Ecosystem == model.EcosystemNPM {
				// When the project declares its dependencies in package.json files,
				// those declarations are authoritative: lockfile entries not
				// declared anywhere are transitive. Workspace members (package.json
				// in subdirectories) count for the workspace lockfile, so monorepos
				// classify correctly.
				if names := subtreeNames(directByDir, dir); names != nil {
					deps[i].Direct = names[deps[i].Name]
				}
			}
			if deps[i].Ecosystem == model.EcosystemPyPI && source.Kind != KindRequirementsTxt {
				// poetry.lock, uv.lock and Pipfile.lock do not mark direct
				// dependencies: pyproject.toml (or the Pipfile) decides.
				if names := subtreeNames(directPyDirs, dir); names != nil {
					deps[i].Direct = names[deps[i].Name]
				}
			}
		}
		all = append(all, deps...)
	}

	inventory.Dependencies = dedupe(all)
	SortDependencies(inventory.Dependencies)
	inventory.Edges = normalizeEdges(allEdges, inventory.Dependencies)
	return inventory, warnings, nil
}

// subtreeNames merges the direct dependency names declared in dir and any of
// its subdirectories. A root lockfile in a monorepo therefore sees every
// workspace member's direct dependencies; a nested lockfile only sees its own
// subtree.
func subtreeNames(directByDir map[string]map[string]bool, dir string) map[string]bool {
	dir = strings.TrimSuffix(filepath.ToSlash(dir), "/")
	merged := make(map[string]bool)
	found := false
	for d, names := range directByDir {
		ds := strings.TrimSuffix(filepath.ToSlash(d), "/")
		if dir == "." || ds == dir || strings.HasPrefix(ds, dir+"/") {
			found = true
			for name := range names {
				merged[name] = true
			}
		}
	}
	if !found {
		return nil
	}
	return merged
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
// the direct classification when any source classified it as direct.
func dedupe(deps []model.Dependency) []model.Dependency {
	merged := make(map[string]model.Dependency, len(deps))
	order := make([]string, 0, len(deps))
	for _, dep := range deps {
		key := string(dep.Ecosystem) + "|" + dep.Name + "|" + dep.Version
		if existing, ok := merged[key]; ok {
			existing.Direct = existing.Direct || dep.Direct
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
