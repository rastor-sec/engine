package engine

import (
	"github.com/rastor-sec/engine/internal/jssymbols"
	"github.com/rastor-sec/engine/internal/model"
	"github.com/rastor-sec/engine/internal/vulnsymbols"
)

// applyJSSymbols records the symbols the project calls from each npm package
// and correlates them with the curated vulnerable-symbol dataset.
//
// A curated advisory with a called affected symbol becomes symbol evidence; a
// module-wide advisory on an imported package becomes module evidence; importing
// a package without curated coverage stays at import evidence. If the package is
// imported but none of the affected symbols are called, the finding is marked
// not_used and down-weighted.
func applyJSSymbols(findings []model.Finding, usages map[string]*jssymbols.Usage, directByPURL map[string]bool) int {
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

		if !usage.Imported {
			setReachability(f, model.ReachabilityNotImported, directByPURL)
			continue
		}

		entry, ok := vulnsymbols.Lookup(f.ExternalRefs, f.Package.Name)
		if !ok {
			// Curated coverage does not know this advisory; keep import-level
			// evidence rather than pretending to have symbol evidence.
			if !f.Reachability.Positive() {
				setReachability(f, model.ReachabilityImport, directByPURL)
			}
			continue
		}
		refined++
		symbol, matched := entry.Matches(usage.Symbols)
		if matched {
			applySymbolConfirmation(f, symbol, entry, directByPURL)
		} else {
			applySymbolAbsence(f, entry, directByPURL)
		}
	}
	return refined
}

// applySymbolConfirmation marks a finding reachable because the project uses an
// affected symbol (or the whole package, for module-wide advisories).
func applySymbolConfirmation(f *model.Finding, symbol string, entry vulnsymbols.Entry, directByPURL map[string]bool) {
	level := model.ReachabilitySymbol
	if symbol == "" {
		level = model.ReachabilityModule
		symbol = "module"
	}
	setReachability(f, level, directByPURL)
	if f.Evidence == nil {
		f.Evidence = map[string]any{}
	}
	f.Evidence["symbol"] = symbol
	f.Evidence["symbol_source"] = "curated"
	f.Evidence["symbol_advisory"] = entry.Aliases[0]
	f.Evidence["symbol_note"] = entry.Note
}

// applySymbolAbsence marks a finding not reachable because the project imports
// the package but never uses an affected symbol.
func applySymbolAbsence(f *model.Finding, entry vulnsymbols.Entry, directByPURL map[string]bool) {
	setReachability(f, model.ReachabilityNotUsed, directByPURL)
	if f.Evidence == nil {
		f.Evidence = map[string]any{}
	}
	f.Evidence["symbol_source"] = "curated"
	f.Evidence["symbol_advisory"] = entry.Aliases[0]
	f.Evidence["symbol_not_used"] = entry.Symbols
	f.Evidence["symbol_note"] = entry.Note
}

// setReachability records the evidence level, the derived boolean and the
// resulting priority in one place.
func setReachability(f *model.Finding, level model.ReachabilityEvidence, directByPURL map[string]bool) {
	f.Reachability = level
	reachable := level.Positive()
	f.Reachable = &reachable
	f.Priority = priority(f.Severity, directByPURL[f.Package.PURL], level)
}
