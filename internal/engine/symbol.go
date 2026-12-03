package engine

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/rastro-sec/engine/internal/govulncheck"
	"github.com/rastro-sec/engine/internal/model"
)

// applySymbolReachability marks Go SCA findings confirmed by govulncheck and
// records the vulnerable symbol plus the call path as evidence.
//
// A hit only applies when the vulnerable module matches the finding's package,
// one of the finding's identifiers (OSV id, CVE or GHSA alias) matches, and the
// hit carries a symbol (module-level hits only prove the module is imported).
func applySymbolReachability(findings []model.Finding, hits []govulncheck.Finding, directByPURL map[string]bool) int {
	matched := 0
	for i := range findings {
		f := &findings[i]
		if f.Package == nil || f.Package.Ecosystem != model.EcosystemGo {
			continue
		}
		hit, ok := matchSymbolHit(*f, hits)
		if !ok {
			continue
		}
		reachable := true
		f.Reachable = &reachable
		f.Priority = priority(f.Severity, directByPURL[f.Package.PURL], &reachable)
		if f.Evidence == nil {
			f.Evidence = map[string]any{}
		}
		f.Evidence["symbol_reachable"] = true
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

// matchSymbolHit returns the symbol-level govulncheck hit that proves a finding
// reachable. Module-level hits are ignored.
func matchSymbolHit(f model.Finding, hits []govulncheck.Finding) (govulncheck.Finding, bool) {
	for _, hit := range hits {
		if hit.Module != f.Package.Name || hit.Function == "" {
			continue
		}
		if !referencesMatch(hit, f.ExternalRefs) {
			continue
		}
		return hit, true
	}
	return govulncheck.Finding{}, false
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
