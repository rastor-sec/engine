package report

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/appsecuy/engine/internal/model"
)

// Options controls SBOM rendering.
type Options struct {
	// EngineVersion is recorded in metadata.tools.
	EngineVersion string
	// Now allows tests to pin the timestamp.
	Now func() time.Time
}

// bom is a CycloneDX 1.5 software bill of materials.
// Reference: https://cyclonedx.org/docs/1.5/json/
type bom struct {
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     bomMetadata     `json:"metadata"`
	Components   []component     `json:"components"`
	Dependencies []bomDependency `json:"dependencies,omitempty"`
}

// bomDependency is one node of the SBOM dependency graph.
type bomDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

type bomMetadata struct {
	Timestamp string           `json:"timestamp"`
	Tools     []bomTool        `json:"tools"`
	Component *bomComponentRef `json:"component,omitempty"`
}

type bomTool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type bomComponentRef struct {
	Type   string `json:"type"`
	Name   string `json:"name"`
	BomRef string `json:"bom-ref,omitempty"`
}

type component struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl"`
	BomRef  string `json:"bom-ref"`
	Scope   string `json:"scope,omitempty"`
	Group   string `json:"group,omitempty"`
}

// rootBomRef identifies the application component in the dependency graph.
const rootBomRef = "urn:appsec-engine:application"

// CycloneDX renders the inventory as a CycloneDX 1.5 SBOM.
//
// The document is deterministic: the serial number is derived from the
// component set, so scanning the same project twice produces the same SBOM.
// When the inventory carries dependency edges, the SBOM exposes the graph via
// bom-ref/dependencies (root application -> direct dependencies included).
func CycloneDX(inv model.Inventory, opts Options) ([]byte, error) {
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	engineVersion := opts.EngineVersion
	if engineVersion == "" {
		engineVersion = "unknown"
	}

	components := make([]component, 0, len(inv.Dependencies))
	known := make(map[string]bool, len(inv.Dependencies))
	dependsOn := make(map[string][]string, len(inv.Dependencies)+1)
	for _, dep := range inv.Dependencies {
		scope := "optional"
		if dep.Direct {
			scope = "required"
		}
		group, name := splitGroup(dep.Ecosystem, dep.Name)
		components = append(components, component{
			Type:    "library",
			Group:   group,
			Name:    name,
			Version: dep.Version,
			PURL:    dep.PURL,
			BomRef:  dep.PURL,
			Scope:   scope,
		})
		known[dep.PURL] = true
		dependsOn[dep.PURL] = []string{}
		if dep.Direct {
			dependsOn[rootBomRef] = append(dependsOn[rootBomRef], dep.PURL)
		}
	}
	for _, edge := range inv.Edges {
		if known[edge.From] && known[edge.To] && edge.From != edge.To {
			dependsOn[edge.From] = append(dependsOn[edge.From], edge.To)
		}
	}

	// Emit one graph node per component plus the application root.
	refs := make([]string, 0, len(components)+1)
	refs = append(refs, rootBomRef)
	for _, c := range components {
		refs = append(refs, c.BomRef)
	}
	dependencies := make([]bomDependency, 0, len(refs))
	for _, ref := range refs {
		dependencies = append(dependencies, bomDependency{Ref: ref, DependsOn: dedupeSort(dependsOn[ref])})
	}

	doc := bom{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.5",
		SerialNumber: deterministicSerial(components),
		Version:      1,
		Metadata: bomMetadata{
			Timestamp: now().UTC().Format(time.RFC3339),
			Tools: []bomTool{{
				Vendor:  "AppSecUY",
				Name:    "appsec-engine",
				Version: engineVersion,
			}},
			Component: &bomComponentRef{Type: "application", Name: inv.Path, BomRef: rootBomRef},
		},
		Components:   components,
		Dependencies: dependencies,
	}
	return json.MarshalIndent(doc, "", "  ")
}

// dedupeSort returns sorted, unique references; empty stays nil so the JSON
// emits [] rather than null for known nodes.
func dedupeSort(refs []string) []string {
	if len(refs) == 0 {
		return []string{}
	}
	seen := make(map[string]bool, len(refs))
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		if !seen[ref] {
			seen[ref] = true
			out = append(out, ref)
		}
	}
	sort.Strings(out)
	return out
}

// splitGroup separates the namespace from the component name. npm scoped
// packages expose their scope as group; everything else stays flat.
func splitGroup(eco model.Ecosystem, name string) (group, base string) {
	if eco == model.EcosystemNPM {
		for i := 0; i < len(name); i++ {
			if name[i] == '/' && i > 0 {
				return name[:i], name[i+1:]
			}
		}
	}
	return "", name
}

// deterministicSerial derives a stable urn:uuid from the component set.
func deterministicSerial(components []component) string {
	h := sha256.New()
	for _, c := range components {
		fmt.Fprintf(h, "%s|%s|%s|%s\n", c.Group, c.Name, c.Version, c.Scope)
	}
	sum := h.Sum(nil)
	// Format as a name-based (v5 layout) UUID for a valid urn:uuid value.
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x50 // version 5
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
