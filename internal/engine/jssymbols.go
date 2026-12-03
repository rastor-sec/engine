package engine

import (
	"github.com/rastro-sec/engine/internal/jssymbols"
	"github.com/rastro-sec/engine/internal/model"
	"github.com/rastro-sec/engine/internal/vulnsymbols"
)

// applyJSSymbols records the symbols the project uses from each npm package and
// correlates them with the curated vulnerable-symbol dataset.
//
// Findings with an entry in the dataset are refined: if the project uses an
// affected symbol (or the whole package for module-wide advisories) the finding
// is reachable; if the package is imported but none of the affected symbols are
// used, it is marked not reachable and down-weighted.
func applyJSSymbols(findings []model.Finding, usages map[string]*jssymbols.Usage, directByPURL map[string]bool) int {
	refined := 0
	for i := range findings {
		f := &findings[i]
		if f.Package == nil || f.Package.Ecosystem != model.EcosystemNPM {
			continue
		}
		usage := usages[f.Package.Name]
		if usage != nil {
			if f.Evidence == nil {
				f.Evidence = map[string]any{}
			}
			f.Evidence["js_imported"] = usage.Imported
			f.Evidence["imported_symbols"] = usage.SortedSymbols()
		}

		entry, ok := vulnsymbols.Lookup(f.ExternalRefs, f.Package.Name)
		if !ok {
			continue // unknown advisory: keep import-level reachability
		}
		refined++
		if usage == nil || !usage.Imported {
			continue
		}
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
// affected symbol.
func applySymbolConfirmation(f *model.Finding, symbol string, entry vulnsymbols.Entry, directByPURL map[string]bool) {
	reachable := true
	f.Reachable = &reachable
	if f.Evidence == nil {
		f.Evidence = map[string]any{}
	}
	if symbol == "" {
		symbol = "module"
	}
	f.Evidence["symbol"] = symbol
	f.Evidence["symbol_source"] = "curated"
	f.Evidence["symbol_advisory"] = entry.Aliases[0]
	f.Evidence["symbol_note"] = entry.Note
	f.Priority = priority(f.Severity, directByPURL[f.Package.PURL], &reachable)
}

// applySymbolAbsence marks a finding not reachable because the project imports
// the package but never uses an affected symbol.
func applySymbolAbsence(f *model.Finding, entry vulnsymbols.Entry, directByPURL map[string]bool) {
	reachable := false
	f.Reachable = &reachable
	if f.Evidence == nil {
		f.Evidence = map[string]any{}
	}
	f.Evidence["symbol_source"] = "curated"
	f.Evidence["symbol_advisory"] = entry.Aliases[0]
	f.Evidence["symbol_not_used"] = entry.Symbols
	f.Evidence["symbol_note"] = entry.Note
	f.Priority = priority(f.Severity, directByPURL[f.Package.PURL], &reachable)
}
