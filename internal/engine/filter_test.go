package engine

import (
	"testing"

	"github.com/rastor-sec/engine/internal/model"
)

func TestFilterReportKeepsOnlySelected(t *testing.T) {
	reachable := true
	epss := 0.8
	report := Report{
		Findings: []model.Finding{
			{Fingerprint: "a", Severity: model.SeverityCritical, Reachability: model.ReachabilitySymbol, Reachable: &reachable, KEV: true, EPSS: &epss,
				Package: &model.PackageRef{Ecosystem: model.EcosystemNPM, Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20"}},
			{Fingerprint: "b", Severity: model.SeverityHigh},
		},
		Stats: Stats{Findings: 2, BySeverity: map[string]int{"critical": 1, "high": 1},
			BySource: map[string]int{"sca": 2}, Reachable: 1, KEVFindings: 1, EPSSHigh: 1},
	}
	filtered := FilterReport(report, map[string]bool{"a": true})
	if len(filtered.Findings) != 1 || filtered.Findings[0].Fingerprint != "a" {
		t.Fatalf("findings: %+v", filtered.Findings)
	}
	if filtered.Stats.Findings != 1 || filtered.Stats.BySeverity["critical"] != 1 || filtered.Stats.BySeverity["high"] != 0 {
		t.Fatalf("stats: %+v", filtered.Stats)
	}
	if filtered.Stats.Reachable != 1 || filtered.Stats.KEVFindings != 1 || filtered.Stats.EPSSHigh != 1 {
		t.Fatalf("threat stats: %+v", filtered.Stats)
	}
	if filtered.Stats.Reachability["symbol"] != 1 {
		t.Fatalf("reachability stats: %+v", filtered.Stats.Reachability)
	}
	if filtered.Diff != nil {
		t.Fatal("a filtered report must not keep a diff")
	}
}
