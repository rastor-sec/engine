package report

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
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
	BOMFormat    string      `json:"bomFormat"`
	SpecVersion  string      `json:"specVersion"`
	SerialNumber string      `json:"serialNumber"`
	Version      int         `json:"version"`
	Metadata     bomMetadata `json:"metadata"`
	Components   []component `json:"components"`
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
	Type string `json:"type"`
	Name string `json:"name"`
}

type component struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl"`
	Scope   string `json:"scope,omitempty"`
	Group   string `json:"group,omitempty"`
}

// CycloneDX renders the inventory as a CycloneDX 1.5 SBOM.
//
// The document is deterministic: the serial number is derived from the
// component set, so scanning the same project twice produces the same SBOM.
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
			Scope:   scope,
		})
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
			Component: &bomComponentRef{Type: "application", Name: inv.Path},
		},
		Components: components,
	}
	return json.MarshalIndent(doc, "", "  ")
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
