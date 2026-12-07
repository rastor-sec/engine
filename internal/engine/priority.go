package engine

import (
	"fmt"

	"github.com/rastor-sec/engine/internal/model"
)

// priorityInput collects every input that affects a finding's 0-100 score.
// Keeping it as a value makes the score reproducible from the report alone and
// easy to test.
type priorityInput struct {
	Severity   model.Severity
	Direct     bool
	Scope      model.DependencyScope
	Reach      model.ReachabilityEvidence
	FixVersion string
	KEV        bool
	EPSS       *float64
}

// computePriority returns the score and the human-readable factors behind it.
//
// The order is deliberate: severity sets the base, then exposure modifiers
// (directness, scope, reachability, fix availability), then exploit
// intelligence (KEV floor, EPSS boost). Every factor that changes the score is
// recorded, so the report can explain itself.
func computePriority(in priorityInput) (int, []model.PriorityFactor) {
	base, severityDetail := severityBase(in.Severity)
	factors := []model.PriorityFactor{{
		Factor: "severity",
		Impact: fmt.Sprintf("base %d", base),
		Detail: severityDetail,
	}}
	score := base

	if in.Direct {
		score = score * 110 / 100
		factors = append(factors, model.PriorityFactor{
			Factor: "direct_dependency",
			Impact: "+10%",
			Detail: "declared by the project",
		})
	} else {
		factors = append(factors, model.PriorityFactor{
			Factor: "direct_dependency",
			Impact: "+0%",
			Detail: "transitive dependency",
		})
	}

	switch in.Scope {
	case model.ScopeDevelopment:
		score = score * 70 / 100
		factors = append(factors, model.PriorityFactor{
			Factor: "dependency_scope",
			Impact: "-30%",
			Detail: "development-only dependency",
		})
	case model.ScopeProduction:
		factors = append(factors, model.PriorityFactor{
			Factor: "dependency_scope",
			Impact: "+0%",
			Detail: "production dependency",
		})
	}

	switch in.Reach {
	case model.ReachabilitySymbol:
		score = score * 115 / 100
		factors = append(factors, model.PriorityFactor{
			Factor: "reachability",
			Impact: "+15%",
			Detail: "vulnerable symbol confirmed",
		})
	case model.ReachabilityModule, model.ReachabilityImport:
		score = score * 105 / 100
		factors = append(factors, model.PriorityFactor{
			Factor: "reachability",
			Impact: "+5%",
			Detail: "package imported, symbol not proven",
		})
	case model.ReachabilityNotUsed, model.ReachabilityNotImported:
		score = score * 60 / 100
		factors = append(factors, model.PriorityFactor{
			Factor: "reachability",
			Impact: "-40%",
			Detail: "no use of the vulnerable code found",
		})
	default:
		factors = append(factors, model.PriorityFactor{
			Factor: "reachability",
			Impact: "+0%",
			Detail: "no source evidence",
		})
	}

	if in.FixVersion != "" {
		score = score * 105 / 100
		factors = append(factors, model.PriorityFactor{
			Factor: "fix_available",
			Impact: "+5%",
			Detail: "fixed in " + in.FixVersion,
		})
	}

	if in.KEV {
		if score < 95 {
			score = 95
		}
		factors = append(factors, model.PriorityFactor{
			Factor: "kev",
			Impact: "floor 95",
			Detail: "listed in CISA KEV",
		})
	}

	if in.EPSS != nil && *in.EPSS >= 0.5 {
		score = score * 115 / 100
		factors = append(factors, model.PriorityFactor{
			Factor: "epss",
			Impact: "+15%",
			Detail: fmt.Sprintf("EPSS %.2f", *in.EPSS),
		})
	}

	if score > 100 {
		score = 100
	}
	if score < 1 {
		score = 1
	}
	return score, factors
}

// severityBase maps a severity to its starting score. Unknown severity gets a
// deliberately conservative base instead of pretending the finding is critical
// or harmless.
func severityBase(sev model.Severity) (int, string) {
	switch sev {
	case model.SeverityCritical:
		return 95, "critical"
	case model.SeverityHigh:
		return 80, "high"
	case model.SeverityMedium:
		return 55, "medium"
	case model.SeverityLow:
		return 30, "low"
	case model.SeverityInfo:
		return 10, "info"
	default:
		return 20, "unknown severity (conservative base)"
	}
}

// priority is the legacy three-argument form used by tests and by code paths
// that do not have a full finding yet.
func priority(sev model.Severity, direct bool, reach model.ReachabilityEvidence) int {
	score, _ := computePriority(priorityInput{Severity: sev, Direct: direct, Reach: reach})
	return score
}

// applyPriority recomputes the score and attaches its explanation.
func applyPriority(f *model.Finding) {
	score, factors := computePriority(priorityInput{
		Severity:   f.Severity,
		Direct:     f.Direct,
		Scope:      f.DependencyScope,
		Reach:      f.Reachability,
		FixVersion: f.FixVersion,
		KEV:        f.KEV,
		EPSS:       f.EPSS,
	})
	f.Priority = score
	f.PriorityFactors = factors
	f.PriorityExplanation = model.PriorityExplanation(factors)
}

// defaultConclusion maps evidence to the human-facing state. Negative evidence
// only becomes not_reachable when the source analysis had complete coverage.
func defaultConclusion(level model.ReachabilityEvidence, complete bool) (model.ReachabilityState, model.Confidence) {
	switch level {
	case model.ReachabilitySymbol:
		return model.ReachabilityConfirmed, model.ConfidenceHigh
	case model.ReachabilityModule:
		return model.ReachabilityProbable, model.ConfidenceMedium
	case model.ReachabilityImport:
		return model.ReachabilityProbable, model.ConfidenceLow
	case model.ReachabilityNotUsed, model.ReachabilityNotImported:
		if complete {
			return model.ReachabilityNotReachable, model.ConfidenceHigh
		}
		return model.ReachabilityUnknownState, model.ConfidenceLow
	default:
		return model.ReachabilityUnknownState, model.ConfidenceLow
	}
}

// setReachability records the evidence level, the human-facing conclusion and
// the resulting priority. An empty state or confidence is derived from the
// evidence; curated callers can override both when the dataset's confidence is
// lower than the evidence level suggests.
func setReachability(f *model.Finding, level model.ReachabilityEvidence, state model.ReachabilityState, confidence model.Confidence, complete bool) {
	derivedState, derivedConfidence := defaultConclusion(level, complete)
	if state == "" {
		state = derivedState
	}
	if confidence == "" {
		confidence = derivedConfidence
	}
	f.ReachabilityState = state
	f.ReachabilityConfidence = confidence
	if state == model.ReachabilityUnknownState {
		// Do not leave negative evidence behind: it would both read as a
		// conclusion and apply the -40% reachability discount even though
		// coverage could not support one.
		f.Reachability = model.ReachabilityUnknown
		f.Reachable = nil
	} else {
		f.Reachability = level
		reachable := level.Positive()
		f.Reachable = &reachable
	}
	applyPriority(f)
}
