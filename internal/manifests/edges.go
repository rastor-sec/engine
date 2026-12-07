package manifests

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/rastor-sec/engine/internal/model"
)

// extractEdges recovers dependency-to-dependency edges from a lockfile.
// Formats without a resolvable graph (go.mod/go.sum, requirements.txt) return
// nothing; the SBOM then simply omits the graph.
func extractEdges(source Source, data []byte) ([]model.DependencyEdge, error) {
	switch source.Kind {
	case KindPackageLock:
		return parsePackageLockEdges(data)
	case KindPNPMLock:
		return parsePNPMLockEdges(data)
	case KindYarnLock:
		return parseYarnLockEdges(data)
	}
	return nil, nil
}

// parsePackageLockEdges extracts the graph from package-lock.json.
//
// v2/v3: each "packages" entry lists its direct dependencies by name; the
// child install path is resolved against the flat map (nested node_modules
// paths included). v1: the nested "dependencies" tree encodes the graph
// directly.
func parsePackageLockEdges(data []byte) ([]model.DependencyEdge, error) {
	var lock packageLock
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("package-lock.json edges: %w", err)
	}
	var edges []model.DependencyEdge

	if lock.LockfileVersion >= 2 && len(lock.Packages) > 0 {
		resolve := func(parentKey, childName string) (string, bool) {
			// Node resolves a child from the parent's own node_modules first,
			// then walks up through each ancestor node_modules. A top-level
			// parent still needs the nested candidate before the hoisted one;
			// otherwise a nested version conflict links to the wrong package.
			for _, candidate := range npmResolutionCandidates(parentKey, childName) {
				if meta, ok := lock.Packages[candidate]; ok && meta.Version != "" {
					return PURL(model.EcosystemNPM, childName, meta.Version), true
				}
			}
			return "", false
		}
		for key, meta := range lock.Packages {
			if key == "" || meta.Version == "" {
				continue
			}
			parentName, ok := nameFromInstallPath(key)
			if !ok {
				continue
			}
			parentPURL := PURL(model.EcosystemNPM, parentName, meta.Version)
			for childName := range meta.Dependencies {
				if child, ok := resolve(key, childName); ok {
					edges = append(edges, model.DependencyEdge{From: parentPURL, To: child})
				}
			}
		}
		return edges, nil
	}

	var walk func(entries map[string]lockDependency, parentPURL string)
	walk = func(entries map[string]lockDependency, parentPURL string) {
		for name, meta := range entries {
			if meta.Version == "" {
				continue
			}
			child := PURL(model.EcosystemNPM, name, meta.Version)
			if parentPURL != "" {
				edges = append(edges, model.DependencyEdge{From: parentPURL, To: child})
			}
			if len(meta.Dependencies) > 0 {
				walk(meta.Dependencies, child)
			}
		}
	}
	walk(lock.Dependencies, "")
	return edges, nil
}

// npmResolutionCandidates lists the install paths to probe for a child, from
// the parent's own node_modules up to the project root.
func npmResolutionCandidates(parentKey, childName string) []string {
	var candidates []string
	dir := parentKey
	for {
		if dir == "" {
			candidates = append(candidates, "node_modules/"+childName)
			return candidates
		}
		candidates = append(candidates, dir+"/node_modules/"+childName)
		if idx := strings.LastIndex(dir, "/node_modules/"); idx >= 0 {
			dir = dir[:idx]
			continue
		}
		if strings.HasPrefix(dir, "node_modules/") {
			dir = ""
			continue
		}
		// A workspace package path such as "packages/app" resolves through
		// the root node_modules.
		dir = ""
	}
}

// nameFromInstallPath extracts the package name from an install path.
func nameFromInstallPath(key string) (string, bool) {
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

// parseYarnLockEdges extracts the graph from a yarn.lock file. Yarn v1 lists
// child names under "dependencies:" without resolved versions; a child is only
// linked when exactly one resolved version exists for that name.
func parseYarnLockEdges(data []byte) ([]model.DependencyEdge, error) {
	type block struct {
		name    string
		version string
		parent  string
		edges   []model.DependencyEdge
	}
	var blocks []block
	var current *block
	inDeps := false
	depsIndent := 0

	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimRight(raw, " \t")
		if line == "" {
			current, inDeps = nil, false
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		trimmed := strings.TrimSpace(line)

		if !inDeps {
			if indent == 0 && strings.HasSuffix(trimmed, ":") {
				header := strings.TrimSuffix(trimmed, ":")
				name := ""
				for _, spec := range strings.Split(header, ", ") {
					if n := yarnSpecName(spec); n != "" {
						name = n
						break
					}
				}
				if name != "" {
					blocks = append(blocks, block{name: name})
					current = &blocks[len(blocks)-1]
				}
				continue
			}
			if current == nil {
				continue
			}
			if version, ok := yarnVersionField(trimmed); ok {
				current.version = version
			}
			if trimmed == "dependencies:" {
				inDeps = true
				depsIndent = indent
			}
			continue
		}
		if indent > depsIndent && current != nil {
			// Berry children look like `"name": "npm:^1.0.0"`; v1 children look
			// like `name "1.3.0"`. A nested section ("optionalDependencies:")
			// ends the dependency list.
			if strings.HasSuffix(trimmed, ":") && !strings.Contains(trimmed, `":`) {
				inDeps = false
				continue
			}
			child := trimmed
			if idx := strings.Index(child, ":"); idx >= 0 {
				child = child[:idx]
			}
			if idx := strings.Index(child, " "); idx > 0 {
				child = child[:idx]
			}
			child = strings.Trim(child, `"`)
			if child != "" {
				current.edges = append(current.edges, model.DependencyEdge{From: "pending", To: child})
			}
		}
	}

	// Index resolved versions by name.
	byName := map[string][]string{}
	for _, b := range blocks {
		if b.version == "" {
			continue
		}
		if _, ok := byName[b.name]; !ok {
			byName[b.name] = nil
		}
		byName[b.name] = append(byName[b.name], b.version)
	}
	var out []model.DependencyEdge
	for _, b := range blocks {
		if b.version == "" {
			continue
		}
		parent := PURL(model.EcosystemNPM, b.name, b.version)
		for _, edge := range b.edges {
			versions := byName[edge.To]
			if len(versions) != 1 {
				continue
			}
			out = append(out, model.DependencyEdge{From: parent, To: PURL(model.EcosystemNPM, edge.To, versions[0])})
		}
	}
	return out, nil
}

// normalizeEdges keeps only edges between inventoried packages, removes
// duplicates and sorts deterministically.
func normalizeEdges(edges []model.DependencyEdge, deps []model.Dependency) []model.DependencyEdge {
	known := make(map[string]bool, len(deps))
	for _, dep := range deps {
		known[dep.PURL] = true
	}
	seen := map[model.DependencyEdge]bool{}
	out := make([]model.DependencyEdge, 0, len(edges))
	for _, edge := range edges {
		if edge.From == edge.To || !known[edge.From] || !known[edge.To] || seen[edge] {
			continue
		}
		seen[edge] = true
		out = append(out, edge)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].From != out[j].From {
			return out[i].From < out[j].From
		}
		return out[i].To < out[j].To
	})
	return out
}
