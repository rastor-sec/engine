package engine

import (
	"github.com/appsecuy/engine/internal/jssymbols"
	"github.com/appsecuy/engine/internal/model"
)

// applyJSSymbols records the symbols the project uses from each npm package as
// finding evidence. Symbol-level reachability correlation with known vulnerable
// symbols is applied by the vulnsymbols stage.
func applyJSSymbols(findings []model.Finding, usages map[string]*jssymbols.Usage, directByPURL map[string]bool) int {
	refined := 0
	for i := range findings {
		f := &findings[i]
		if f.Package == nil || f.Package.Ecosystem != model.EcosystemNPM {
			continue
		}
		usage := usages[f.Package.Name]
		if usage == nil {
			continue
		}
		if f.Evidence == nil {
			f.Evidence = map[string]any{}
		}
		f.Evidence["js_imported"] = usage.Imported
		f.Evidence["imported_symbols"] = usage.SortedSymbols()
		refined++
	}
	return refined
}
