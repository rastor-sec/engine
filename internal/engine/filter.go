package engine

import "github.com/rastor-sec/engine/internal/model"

// FilterReport keeps only the findings whose fingerprint is in keep and
// recomputes the summary counters. It is used for baseline (PR) mode, where
// only findings introduced by the change may fail the gate.
func FilterReport(report Report, keep map[string]bool) Report {
	filtered := make([]model.Finding, 0, len(keep))
	for _, f := range report.Findings {
		if keep[f.Fingerprint] {
			filtered = append(filtered, f)
		}
	}
	report.Findings = filtered
	report.Stats.Findings = len(filtered)
	report.Stats.BySeverity = countSeverity(filtered)
	report.Stats.BySource = countSource(filtered)
	reachable, kev, epssHigh := 0, 0, 0
	for _, f := range filtered {
		if isReachable(f) {
			reachable++
		}
		if f.KEV {
			kev++
		}
		if f.EPSS != nil && *f.EPSS >= 0.5 {
			epssHigh++
		}
	}
	report.Stats.Reachable = reachable
	report.Stats.Reachability = countReachability(filtered)
	report.Stats.ReachabilityStates = countReachabilityStates(filtered)
	report.Stats.KEVFindings = kev
	report.Stats.EPSSHigh = epssHigh
	symbolFindings := 0
	for _, f := range filtered {
		if f.Evidence != nil && f.Evidence["symbol_source"] == "curated" {
			symbolFindings++
		}
	}
	report.Stats.SymbolFindings = symbolFindings
	// A filtered report is not comparable with a full scan anymore.
	report.Diff = nil
	return report
}
