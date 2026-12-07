package manifests

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/rastor-sec/engine/internal/model"
)

// pnpmRef is a dependency reference in a pnpm lockfile. v5 stores a plain
// version string; v6+ importers store an object with specifier and version.
type pnpmRef struct {
	Specifier string
	Version   string
}

func (r *pnpmRef) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		r.Version = strings.TrimSpace(node.Value)
		return nil
	case yaml.MappingNode:
		var aux struct {
			Specifier string `yaml:"specifier"`
			Version   string `yaml:"version"`
		}
		if err := node.Decode(&aux); err != nil {
			return err
		}
		r.Specifier = aux.Specifier
		r.Version = strings.TrimSpace(aux.Version)
		return nil
	default:
		return fmt.Errorf("pnpm dependency reference: unexpected YAML kind %d", node.Kind)
	}
}

type pnpmImporter struct {
	Dependencies         map[string]pnpmRef `yaml:"dependencies"`
	DevDependencies      map[string]pnpmRef `yaml:"devDependencies"`
	OptionalDependencies map[string]pnpmRef `yaml:"optionalDependencies"`
}

type pnpmPackage struct {
	Resolution struct {
		Integrity string `yaml:"integrity"`
		Tarball   string `yaml:"tarball"`
	} `yaml:"resolution"`
	Dev                  bool               `yaml:"dev"`
	Optional             bool               `yaml:"optional"`
	DevOptional          bool               `yaml:"devOptional"`
	Dependencies         map[string]pnpmRef `yaml:"dependencies"`
	OptionalDependencies map[string]pnpmRef `yaml:"optionalDependencies"`
}

type pnpmSnapshot struct {
	Dev                  bool               `yaml:"dev"`
	Optional             bool               `yaml:"optional"`
	DevOptional          bool               `yaml:"devOptional"`
	Dependencies         map[string]pnpmRef `yaml:"dependencies"`
	OptionalDependencies map[string]pnpmRef `yaml:"optionalDependencies"`
}

type pnpmLock struct {
	LockfileVersion any                     `yaml:"lockfileVersion"`
	Importers       map[string]pnpmImporter `yaml:"importers"`
	Packages        map[string]pnpmPackage  `yaml:"packages"`
	Snapshots       map[string]pnpmSnapshot `yaml:"snapshots"`
	Dependencies    map[string]pnpmRef      `yaml:"dependencies"`
	DevDependencies map[string]pnpmRef      `yaml:"devDependencies"`
	Optional        map[string]pnpmRef      `yaml:"optionalDependencies"`
}

// pnpmEntry is one resolved package plus the graph information needed to
// classify production and development scopes.
type pnpmEntry struct {
	name        string
	version     string
	dev         bool
	optional    bool
	devOptional bool
	children    []pnpmChild
}

type pnpmChild struct {
	name    string
	version string
}

// loadPNPMLock parses a pnpm lockfile. It accepts v5 (slash-separated keys),
// v6-v8 (/name@version keys) and v9 (name@version keys, snapshots section).
func loadPNPMLock(data []byte) (pnpmLock, error) {
	var lock pnpmLock
	if err := yaml.Unmarshal(data, &lock); err != nil {
		return pnpmLock{}, fmt.Errorf("pnpm-lock.yaml: %w", err)
	}
	return lock, nil
}

// pnpmKeyRe matches a pnpm package key. The name is matched lazily so that
// scope separators are not mistaken for the version separator; the trailing
// group consumes peer suffixes such as "(react@18.2.0)" and the v5
// "_react@18.2.0" form.
var pnpmKeyRe = regexp.MustCompile(`^(.+?)(?:@|/)(v?\d+\.\d+\.\d+(?:[-+][\w.+-]+)?)(?:[(_].*)?$`)

// pnpmKey parses a pnpm package key into name and version. It supports
// "/name@1.2.3", "/@scope/name@1.2.3", "name@1.2.3", "@scope/name@1.2.3" and
// the v5 slash form "/name/1.2.3". Peer suffixes such as "(react@18.2.0)" and
// "_react@18.2.0" are stripped.
func pnpmKey(raw string) (name, version string, ok bool) {
	entry := strings.TrimSpace(raw)
	entry = strings.Trim(entry, `"'`)
	entry = strings.TrimPrefix(entry, "/")
	match := pnpmKeyRe.FindStringSubmatch(entry)
	if match == nil {
		return "", "", false
	}
	return match[1], match[2], true
}

// pnpmPlainVersion recognizes a bare version, optionally followed by a peer
// suffix: "1.2.3", "1.2.3(react@18.2.0)" or "1.2.3_react@18.2.0". Parentheses
// and underscores cannot appear in a semver version, so the first one starts
// the suffix. This check runs before pnpmKey because a v5 suffix such as
// "1.2.3_react@18.2.0" would otherwise look like the key "1.2.3_react@18.2.0".
func pnpmPlainVersion(raw string) (string, bool) {
	version := strings.TrimSpace(raw)
	version = strings.TrimPrefix(version, "/")
	if idx := strings.IndexAny(version, "(_"); idx > 0 {
		version = version[:idx]
	}
	if semverLike(version) {
		return version, true
	}
	return "", false
}

// pnpmRefVersion extracts a concrete version from an importer or graph
// reference. References may be plain versions, full package keys or versions
// with peer suffixes.
func pnpmRefVersion(raw string) (string, bool) {
	if version, ok := pnpmPlainVersion(raw); ok {
		return version, true
	}
	entry := strings.TrimSpace(raw)
	entry = strings.TrimPrefix(entry, "/")
	if name, v, ok := pnpmKey(entry); ok && name != "" {
		return v, true
	}
	return "", false
}

// parsePNPMLock extracts resolved dependencies from a pnpm lockfile.
func parsePNPMLock(data []byte) ([]model.Dependency, error) {
	lock, err := loadPNPMLock(data)
	if err != nil {
		return nil, err
	}
	entries, seeds := pnpmInventory(lock)
	if len(entries) == 0 {
		return nil, fmt.Errorf("no package entries found")
	}

	// Direct dependency classification comes from importers (v6+) or the
	// root dependency maps (v5).
	direct := make(map[string]model.DependencyScope, len(seeds))
	for _, seed := range seeds {
		key := seed.name + "@" + seed.version
		direct[key] = model.MergeScope(direct[key], seed.scope)
	}

	prodReach, devReach := pnpmScopes(entries, seeds)
	deps := make([]model.Dependency, 0, len(entries))
	for _, entry := range entries {
		key := entry.name + "@" + entry.version
		scope := model.ScopeUnknown
		switch {
		case prodReach[key]:
			scope = model.ScopeProduction
		case devReach[key]:
			scope = model.ScopeDevelopment
		case entry.dev || entry.devOptional:
			scope = model.ScopeDevelopment
		case entry.optional:
			scope = model.ScopeProduction
		}
		dep := dependency(model.EcosystemNPM, entry.name, entry.version, direct[key] != "")
		dep.Scope = scope
		deps = append(deps, dep)
	}
	return deps, nil
}

// parsePNPMLockEdges extracts the graph from a pnpm lockfile.
func parsePNPMLockEdges(data []byte) ([]model.DependencyEdge, error) {
	lock, err := loadPNPMLock(data)
	if err != nil {
		return nil, err
	}
	entries, _ := pnpmInventory(lock)
	byKey := make(map[string]pnpmEntry, len(entries))
	for _, entry := range entries {
		byKey[entry.name+"@"+entry.version] = entry
	}
	var edges []model.DependencyEdge
	for _, entry := range entries {
		from := PURL(model.EcosystemNPM, entry.name, entry.version)
		for _, child := range entry.children {
			to, ok := resolvePNPMChild(byKey, child)
			if !ok {
				continue
			}
			edges = append(edges, model.DependencyEdge{From: from, To: to})
		}
	}
	return edges, nil
}

func resolvePNPMChild(byKey map[string]pnpmEntry, child pnpmChild) (string, bool) {
	key := child.name + "@" + child.version
	if entry, ok := byKey[key]; ok {
		return PURL(model.EcosystemNPM, entry.name, entry.version), true
	}
	return "", false
}

// pnpmInventory merges the packages and snapshots sections and returns the
// resolved entries plus the direct dependency seeds declared by importers.
func pnpmInventory(lock pnpmLock) ([]pnpmEntry, []pnpmSeed) {
	byKey := make(map[string]*pnpmEntry)
	order := make([]string, 0, len(lock.Packages)+len(lock.Snapshots))
	add := func(key string, dev, optional, devOptional bool, children map[string]pnpmRef) {
		name, version, ok := pnpmKey(key)
		if !ok {
			return
		}
		id := name + "@" + version
		entry, exists := byKey[id]
		if !exists {
			entry = &pnpmEntry{name: name, version: version}
			byKey[id] = entry
			order = append(order, id)
		}
		entry.dev = entry.dev || dev
		entry.optional = entry.optional || optional
		entry.devOptional = entry.devOptional || devOptional
		for childName, ref := range children {
			if child, ok := pnpmChildFromRef(childName, ref.Version); ok {
				entry.children = append(entry.children, child)
			}
		}
	}
	for key, pkg := range lock.Packages {
		add(key, pkg.Dev, pkg.Optional, pkg.DevOptional, mergePNPMRefs(pkg.Dependencies, pkg.OptionalDependencies))
	}
	for key, snapshot := range lock.Snapshots {
		add(key, snapshot.Dev, snapshot.Optional, snapshot.DevOptional, mergePNPMRefs(snapshot.Dependencies, snapshot.OptionalDependencies))
	}

	// Older pnpm versions store the direct dependencies at the root instead
	// of under importers.
	importers := lock.Importers
	if len(importers) == 0 && (len(lock.Dependencies) > 0 || len(lock.DevDependencies) > 0) {
		importers = map[string]pnpmImporter{".": {
			Dependencies:         lock.Dependencies,
			DevDependencies:      lock.DevDependencies,
			OptionalDependencies: lock.Optional,
		}}
	}

	var seeds []pnpmSeed
	seenSeed := make(map[string]bool)
	addSeeds := func(refs map[string]pnpmRef, scope model.DependencyScope) {
		for name, ref := range refs {
			version, ok := pnpmVersion(name, ref.Version)
			if !ok {
				continue
			}
			key := name + "@" + version
			if seenSeed[key] {
				// Production wins over development when a package is declared
				// in both sections.
				for i := range seeds {
					if seeds[i].name == name && seeds[i].version == version {
						seeds[i].scope = model.MergeScope(seeds[i].scope, scope)
					}
				}
				continue
			}
			seenSeed[key] = true
			seeds = append(seeds, pnpmSeed{name: name, version: version, scope: scope})
		}
	}
	for _, importer := range importers {
		addSeeds(importer.Dependencies, model.ScopeProduction)
		addSeeds(importer.OptionalDependencies, model.ScopeProduction)
		addSeeds(importer.DevDependencies, model.ScopeDevelopment)
	}

	entries := make([]pnpmEntry, 0, len(order))
	for _, id := range order {
		entries = append(entries, *byKey[id])
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].name != entries[j].name {
			return entries[i].name < entries[j].name
		}
		return entries[i].version < entries[j].version
	})
	return entries, seeds
}

type pnpmSeed struct {
	name    string
	version string
	scope   model.DependencyScope
}

// pnpmVersion extracts the concrete version from an importer reference. Local
// references (link:, file:, workspace:, git) are not registry versions and are
// skipped.
func pnpmVersion(name, raw string) (string, bool) {
	version, ok := pnpmRefVersion(raw)
	if !ok || !registrableVersion(version) {
		return "", false
	}
	// A plain version (with or without a peer suffix) belongs to the declared
	// dependency name; a full package key must agree with it.
	if _, plain := pnpmPlainVersion(raw); plain {
		return version, true
	}
	entry := strings.TrimSpace(raw)
	entry = strings.TrimPrefix(entry, "/")
	if n, _, keyed := pnpmKey(entry); keyed && n != name {
		return "", false
	}
	return version, true
}

func pnpmChildFromRef(name, raw string) (pnpmChild, bool) {
	version, ok := pnpmRefVersion(raw)
	if !ok {
		return pnpmChild{}, false
	}
	// A plain version (with or without a peer suffix) belongs to the
	// dependency map key. A full key names the real package, which is useful
	// for aliases.
	if _, plain := pnpmPlainVersion(raw); plain {
		return pnpmChild{name: name, version: version}, true
	}
	entry := strings.TrimSpace(raw)
	entry = strings.TrimPrefix(entry, "/")
	if n, _, keyed := pnpmKey(entry); keyed {
		return pnpmChild{name: n, version: version}, true
	}
	return pnpmChild{name: name, version: version}, true
}

func mergePNPMRefs(a, b map[string]pnpmRef) map[string]pnpmRef {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	out := make(map[string]pnpmRef, len(a)+len(b))
	for name, ref := range a {
		out[name] = ref
	}
	for name, ref := range b {
		if _, exists := out[name]; !exists {
			out[name] = ref
		}
	}
	return out
}

// pnpmScopes computes the production and development closures from the direct
// seeds. A package reachable from production dependencies is production even
// if pnpm also marks it as dev.
func pnpmScopes(entries []pnpmEntry, seeds []pnpmSeed) (prod, dev map[string]bool) {
	byKey := make(map[string]pnpmEntry, len(entries))
	for _, entry := range entries {
		byKey[entry.name+"@"+entry.version] = entry
	}
	walk := func(initial []string) map[string]bool {
		seen := make(map[string]bool, len(initial))
		queue := append([]string(nil), initial...)
		for len(queue) > 0 {
			key := queue[0]
			queue = queue[1:]
			if seen[key] {
				continue
			}
			entry, ok := byKey[key]
			if !ok {
				continue
			}
			seen[key] = true
			for _, child := range entry.children {
				childKey := child.name + "@" + child.version
				if !seen[childKey] {
					queue = append(queue, childKey)
				}
			}
		}
		return seen
	}
	var prodSeeds, devSeeds []string
	for _, seed := range seeds {
		key := seed.name + "@" + seed.version
		if seed.scope == model.ScopeDevelopment {
			devSeeds = append(devSeeds, key)
		} else {
			prodSeeds = append(prodSeeds, key)
		}
	}
	prod = walk(prodSeeds)
	dev = walk(devSeeds)
	for key := range prod {
		delete(dev, key)
	}
	return prod, dev
}
