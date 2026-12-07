package engine

import (
	"github.com/rastor-sec/engine/internal/jssymbols"
	"github.com/rastor-sec/engine/internal/model"
	"github.com/rastor-sec/engine/internal/vulnsymbols"
)

// applyJSSymbols records the symbols the project calls from each npm package
// and correlates them with the curated vulnerable-symbol dataset.
//
// A human-reviewed advisory with a called affected symbol becomes confirmed
// symbol evidence; an assisted mapping or a module-wide advisory becomes
// probable evidence. Importing a package without curated coverage stays at
// probable import evidence. Only complete source coverage plus a human-reviewed
// entry may conclude not_reachable.
func applyJSSymbols(findings []model.Finding, usages map[string]*jssymbols.Usage, coverageComplete bool) int {
	refined := 0
	for i := range findings {
		f := &findings[i]
		if f.Package == nil || f.Package.Ecosystem != model.EcosystemNPM {
			continue
		}
		usage := usages[f.Package.Name]
		if usage == nil {
			continue // no source evidence: keep unknown/import-level from the analyzer
		}
		if f.Evidence == nil {
			f.Evidence = map[string]any{}
		}
		f.Evidence["js_imported"] = usage.Imported
		f.Evidence["imported_symbols"] = usage.SortedSymbols()
		if usage.Dynamic {
			f.Evidence["js_dynamic"] = true
		}

		if !usage.Imported {
			setReachability(f, model.ReachabilityNotImported, "", "", coverageComplete)
			continue
		}

		entry, ok := vulnsymbols.Lookup(f.ExternalRefs, f.Package.Name)
		if !ok {
			// Curated coverage does not know this advisory; keep import-level
			// evidence rather than pretending to have symbol evidence.
			if !f.Reachability.Positive() {
				setReachability(f, model.ReachabilityImport, "", "", coverageComplete)
			}
			continue
		}
		refined++
		symbol, matched := entry.Matches(usage.Symbols)
		if matched {
			applySymbolConfirmation(f, symbol, entry, coverageComplete)
		} else if usage.Dynamic {
			applyDynamicAbsence(f, entry)
		} else {
			applySymbolAbsence(f, entry, coverageComplete)
		}
	}
	return refined
}

// applySymbolConfirmation marks a finding reachable because the project uses an
// affected symbol (or the whole package, for module-wide advisories).
func applySymbolConfirmation(f *model.Finding, symbol string, entry vulnsymbols.Entry, coverageComplete bool) {
	if f.Evidence == nil {
		f.Evidence = map[string]any{}
	}
	if symbol == "" {
		// Module-wide advisory: the package is imported, but no symbol-level
		// call proof exists.
		setReachability(f, model.ReachabilityModule, model.ReachabilityProbable, model.ConfidenceMedium, coverageComplete)
		f.Evidence["symbol"] = "module"
	} else if entry.Confidence == vulnsymbols.ConfidenceHuman {
		setReachability(f, model.ReachabilitySymbol, model.ReachabilityConfirmed, model.ConfidenceHigh, coverageComplete)
		f.Evidence["symbol"] = symbol
	} else {
		// Assisted mappings are useful signal, not proof of execution.
		setReachability(f, model.ReachabilitySymbol, model.ReachabilityProbable, model.ConfidenceMedium, coverageComplete)
		f.Evidence["symbol"] = symbol
	}
	f.Evidence["symbol_source"] = "curated"
	f.Evidence["symbol_confidence"] = string(entry.Confidence)
	f.Evidence["symbol_advisory"] = entry.Aliases[0]
	f.Evidence["symbol_note"] = entry.Note
}

// applyDynamicAbsence records that the package was loaded with import(), whose
// namespace exposes every export at runtime. A symbol missing from the static
// scan is therefore not evidence of absence, regardless of dataset confidence.
func applyDynamicAbsence(f *model.Finding, entry vulnsymbols.Entry) {
	if f.Evidence == nil {
		f.Evidence = map[string]any{}
	}
	f.Evidence["symbol_source"] = "curated"
	f.Evidence["symbol_confidence"] = string(entry.Confidence)
	f.Evidence["symbol_advisory"] = entry.Aliases[0]
	f.Evidence["symbol_not_used"] = entry.Symbols
	f.Evidence["symbol_note"] = entry.Note
	f.Evidence["symbol_absence_weak"] = true
	f.Evidence["symbol_absence_reason"] = "dynamic import exposes the whole module namespace"
	setReachability(f, model.ReachabilityImport, model.ReachabilityProbable, model.ConfidenceLow, false)
}

// applySymbolAbsence marks a finding not reachable only when a human-reviewed
// entry and complete source coverage justify it. Otherwise the finding keeps
// probable import evidence and the absence is recorded as weak signal.
func applySymbolAbsence(f *model.Finding, entry vulnsymbols.Entry, coverageComplete bool) {
	if f.Evidence == nil {
		f.Evidence = map[string]any{}
	}
	f.Evidence["symbol_source"] = "curated"
	f.Evidence["symbol_confidence"] = string(entry.Confidence)
	f.Evidence["symbol_advisory"] = entry.Aliases[0]
	f.Evidence["symbol_not_used"] = entry.Symbols
	f.Evidence["symbol_note"] = entry.Note

	if entry.Confidence == vulnsymbols.ConfidenceHuman && coverageComplete {
		setReachability(f, model.ReachabilityNotUsed, model.ReachabilityNotReachable, model.ConfidenceHigh, true)
		return
	}
	setReachability(f, model.ReachabilityImport, model.ReachabilityProbable, model.ConfidenceLow, coverageComplete)
	f.Evidence["symbol_absence_weak"] = true
}
