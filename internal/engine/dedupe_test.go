package engine

import (
	"strings"
	"testing"

	"github.com/rastor-sec/engine/internal/model"
)

func TestDedupeKeyUsesCVE(t *testing.T) {
	f := model.Finding{
		Fingerprint:  "fp",
		ExternalRefs: []string{"GO-2022-1059", "GHSA-69ch-w2m2-3vjp", "CVE-2022-32149"},
		Package:      &model.PackageRef{PURL: "pkg:golang/golang.org/x/text@v0.3.7"},
	}
	if key := dedupeKey(f); key != "pkg:golang/golang.org/x/text@v0.3.7|CVE-2022-32149" {
		t.Fatalf("key: %q", key)
	}
}

func TestDedupeKeyFallsBackToFirstRef(t *testing.T) {
	f := model.Finding{
		Fingerprint:  "fp",
		ExternalRefs: []string{"GHSA-only"},
		Package:      &model.PackageRef{PURL: "pkg:npm/x@1.0.0"},
	}
	if key := dedupeKey(f); key != "pkg:npm/x@1.0.0|GHSA-only" {
		t.Fatalf("key: %q", key)
	}
}

func TestMergeFindings(t *testing.T) {
	score := 9.8
	existing := model.Finding{
		Fingerprint:  "fp",
		Severity:     model.SeverityHigh,
		Priority:     88,
		ExternalRefs: []string{"CVE-2022-32149"},
		FixVersion:   "v0.3.8",
		Evidence:     map[string]any{"file": "go.mod"},
	}
	duplicate := model.Finding{
		Fingerprint:  "fp2",
		Severity:     model.SeverityCritical,
		Priority:     100,
		ExternalRefs: []string{"GO-2022-1059", "CVE-2022-32149"},
		CVSSScore:    &score,
		CVSSVector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		Description:  "longer description",
		Evidence:     map[string]any{"module": "golang.org/x/text"},
	}
	merged := mergeFindings(existing, duplicate)
	// The merged finding is rescored: critical base 95 with a fix (+5%) = 99.
	if merged.Severity != model.SeverityCritical || merged.Priority != 99 {
		t.Fatalf("severity/priority: %+v", merged)
	}
	if !strings.Contains(merged.PriorityExplanation, "fix_available") {
		t.Fatalf("the score must be explained: %+v", merged.PriorityFactors)
	}
	if merged.CVSSScore == nil || *merged.CVSSScore != 9.8 {
		t.Fatalf("cvss: %+v", merged.CVSSScore)
	}
	if len(merged.ExternalRefs) != 2 {
		t.Fatalf("refs: %+v", merged.ExternalRefs)
	}
	if merged.FixVersion != "v0.3.8" {
		t.Fatalf("fix: %q", merged.FixVersion)
	}
	if merged.Evidence["file"] != "go.mod" || merged.Evidence["module"] != "golang.org/x/text" {
		t.Fatalf("evidence: %+v", merged.Evidence)
	}
	if merged.Description != "longer description" {
		t.Fatalf("description: %q", merged.Description)
	}
}
