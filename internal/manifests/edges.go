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
			parentDir := parentKey
			if idx := strings.LastIndex(parentKey, "/node_modules/"); idx >= 0 {
				parentDir = parentKey[:idx]
			} else {
				parentDir = ""
			}
			candidates := []string{}
			if parentDir != "" {
				candidates = append(candidates, parentDir+"/node_modules/"+childName)
			}
			candidates = append(candidates, "node_modules/"+childName)
			for _, candidate := range candidates {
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

// parsePNPMLockEdges extracts the graph from a pnpm lockfile.
//
// Entries live under "packages:" or "snapshots:" as "/name@version", and each
// entry may declare a "dependencies:" block listing child name/version pairs.
func parsePNPMLockEdges(data []byte) ([]model.DependencyEdge, error) {
	lines := strings.Split(string(data), "\n")
	inSection, inDeps := false, false
	parent := ""
	parentIndent := 0
	purls := map[string]string{} // "name@version" -> purl
	var edges []model.DependencyEdge

	for _, raw := range lines {
		line := strings.TrimRight(raw, " \t")
		if line == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		trimmed := strings.TrimSpace(line)
		if indent == 0 {
			inSection = trimmed == "packages:" || trimmed == "snapshots:"
			inDeps, parent = false, ""
			continue
		}
		if !inSection {
			continue
		}
		if !inDeps && strings.HasSuffix(trimmed, ":") && strings.HasPrefix(trimmed, "/") {
			key := strings.TrimSuffix(trimmed, ":")
			key = strings.TrimPrefix(key, "/")
			if idx := strings.Index(key, "("); idx >= 0 {
				key = key[:idx]
			}
			name, version, ok := splitNameVersion(key)
			if !ok {
				continue
			}
			parent = PURL(model.EcosystemNPM, name, version)
			parentIndent = indent
			purls[name+"@"+version] = parent
			continue
		}
		if trimmed == "dependencies:" {
			inDeps = true
			continue
		}
		if inDeps && indent > parentIndent {
			child, version, ok := splitKeyValue(trimmed)
			if !ok || parent == "" {
				continue
			}
			edges = append(edges, model.DependencyEdge{From: parent, To: "pending:" + child + "@" + version})
		}
	}

	// Resolve pending child references against the collected package URLs,
	// stripping virtual-store suffixes such as "(react@18.2.0)".
	resolved := make([]model.DependencyEdge, 0, len(edges))
	for _, edge := range edges {
		if !strings.HasPrefix(edge.To, "pending:") {
			continue
		}
		ref := strings.TrimPrefix(edge.To, "pending:")
		if idx := strings.Index(ref, "("); idx >= 0 {
			ref = ref[:idx]
		}
		if purl, ok := purls[ref]; ok {
			resolved = append(resolved, model.DependencyEdge{From: edge.From, To: purl})
		}
	}
	return resolved, nil
}

// splitNameVersion splits "name@version" (last @ is the separator).
func splitNameVersion(entry string) (name, version string, ok bool) {
	at := strings.LastIndex(entry, "@")
	if at <= 0 || at == len(entry)-1 {
		return "", "", false
	}
	return entry[:at], entry[at+1:], true
}

// splitKeyValue splits a pnpm "name: version" dependency line.
func splitKeyValue(line string) (name, version string, ok bool) {
	parts := strings.SplitN(line, ":", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	name = strings.Trim(strings.TrimSpace(parts[0]), `"`)
	version = strings.Trim(strings.TrimSpace(parts[1]), `"`)
	version = strings.TrimPrefix(version, "/")
	if name == "" || version == "" {
		return "", "", false
	}
	return name, version, true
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
