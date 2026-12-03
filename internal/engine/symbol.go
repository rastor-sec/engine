package engine

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/rastor-sec/engine/internal/govulncheck"
	"github.com/rastor-sec/engine/internal/model"
)

// applySymbolReachability marks Go SCA findings confirmed by govulncheck and
// records the vulnerable symbol plus the call path as evidence. Symbol hits
// become ReachabilitySymbol; module-level hits become ReachabilityModule.
func applySymbolReachability(findings []model.Finding, hits []govulncheck.Finding, directByPURL map[string]bool) int {
	matched := 0
	for i := range findings {
		f := &findings[i]
		if f.Package == nil || f.Package.Ecosystem != model.EcosystemGo {
			continue
		}
		hit, level, ok := matchSymbolHit(*f, hits)
		if !ok {
			continue
		}
		f.Reachability = level
		reachable := true
		f.Reachable = &reachable
		f.Priority = priority(f.Severity, directByPURL[f.Package.PURL], level)
		if f.Evidence == nil {
			f.Evidence = map[string]any{}
		}
		f.Evidence["symbol_reachable"] = level == model.ReachabilitySymbol
		if level == model.ReachabilityModule {
			f.Evidence["module_reachable"] = true
		}
		if hit.Function != "" {
			f.Evidence["symbol"] = hit.Function
		}
		if len(hit.CallPath) > 0 {
			f.Evidence["call_path"] = strings.Join(hit.CallPath, " -> ")
		}
		matched++
	}
	return matched
}

// matchSymbolHit returns the strongest govulncheck hit for a finding. A hit
// with a function is symbol evidence; a module-level hit is weaker evidence that
// the vulnerable module is present in the build.
func matchSymbolHit(f model.Finding, hits []govulncheck.Finding) (govulncheck.Finding, model.ReachabilityEvidence, bool) {
	var best govulncheck.Finding
	bestLevel := model.ReachabilityUnknown
	for _, hit := range hits {
		if hit.Module != f.Package.Name {
			continue
		}
		if !referencesMatch(hit, f.ExternalRefs) {
			continue
		}
		level := model.ReachabilityModule
		if hit.Function != "" {
			level = model.ReachabilitySymbol
		}
		if level.Rank() > bestLevel.Rank() {
			best, bestLevel = hit, level
		}
	}
	if bestLevel == model.ReachabilityUnknown {
		return govulncheck.Finding{}, model.ReachabilityUnknown, false
	}
	return best, bestLevel, true
}

// referencesMatch reports whether a hit shares an identifier with the finding.
func referencesMatch(hit govulncheck.Finding, refs []string) bool {
	if slices.Contains(refs, hit.OSVID) {
		return true
	}
	for _, alias := range hit.Aliases {
		if slices.Contains(refs, alias) {
			return true
		}
	}
	return false
}

// goModulePresent reports whether root contains a Go module.
func goModulePresent(root string) bool {
	info, err := os.Stat(filepath.Join(root, "go.mod"))
	return err == nil && !info.IsDir()
}
