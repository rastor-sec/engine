package report

import (
	"encoding/json"
	"strings"

	"github.com/rastor-sec/engine/internal/model"
)

// sarifLog is a SARIF 2.1.0 document.
// Reference: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	InformationURI string `json:"informationUri,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifResult struct {
	RuleID       string            `json:"ruleId"`
	Level        string            `json:"level"`
	Message      sarifMessage      `json:"message"`
	Fingerprints map[string]string `json:"fingerprints"`
	Locations    []sarifLocation   `json:"locations,omitempty"`
	Properties   map[string]any    `json:"properties,omitempty"`
}

// SARIF renders findings as a SARIF 2.1.0 log.
//
// Findings without a file location (SCA results refer to a manifest) still carry
// their package evidence in properties; secret findings include file and line.
func SARIF(findings []model.Finding, engineVersion string) ([]byte, error) {
	results := make([]sarifResult, 0, len(findings))
	for _, f := range findings {
		result := sarifResult{
			RuleID:       ruleID(f),
			Level:        sarifLevel(f.Severity),
			Message:      sarifMessage{Text: f.Title},
			Fingerprints: map[string]string{"rastor/v1": f.Fingerprint},
			Properties:   sarifProperties(f),
		}
		if file, ok := f.Evidence["file"].(string); ok && file != "" {
			loc := sarifLocation{PhysicalLocation: sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: file},
			}}
			if line, ok := f.Evidence["line"].(int); ok && line > 0 {
				loc.PhysicalLocation.Region = &sarifRegion{StartLine: line}
			}
			result.Locations = []sarifLocation{loc}
		}
		results = append(results, result)
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "rastor",
				Version:        engineVersion,
				InformationURI: "https://github.com/rastor-sec/engine",
			}},
			Results: results,
		}},
	}
	return json.MarshalIndent(log, "", "  ")
}

// ruleID returns the most specific identifier available (CVE, GHSA or rule ID).
func ruleID(f model.Finding) string {
	if len(f.ExternalRefs) > 0 {
		return f.ExternalRefs[0]
	}
	if f.Package != nil {
		return strings.ReplaceAll(f.Package.PURL, "pkg:", "")
	}
	return f.Fingerprint
}

// sarifLevel maps the severity scale to SARIF levels. Unknown severity maps to
// warning, not note: the risk is unproven, not absent.
func sarifLevel(sev model.Severity) string {
	switch sev {
	case model.SeverityCritical, model.SeverityHigh:
		return "error"
	case model.SeverityMedium, model.SeverityUnknown:
		return "warning"
	default:
		return "note"
	}
}

func sarifProperties(f model.Finding) map[string]any {
	props := map[string]any{
		"severity": string(f.Severity),
		"priority": f.Priority,
		"source":   string(f.Source),
	}
	if f.CVSSScore != nil {
		props["cvss_score"] = *f.CVSSScore
	}
	if f.CVSSVector != "" {
		props["cvss_vector"] = f.CVSSVector
	}
	if f.Reachable != nil {
		props["reachable"] = *f.Reachable
	}
	if f.Reachability != "" {
		props["reachability"] = string(f.Reachability)
	}
	if f.FixVersion != "" {
		props["fix_version"] = f.FixVersion
	}
	if f.Package != nil {
		props["package"] = map[string]string{
			"ecosystem": string(f.Package.Ecosystem),
			"name":      f.Package.Name,
			"version":   f.Package.Version,
			"purl":      f.Package.PURL,
		}
	}
	return props
}
