package engine

import (
	"fmt"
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

// addUnmatchedGovulncheck turns govulncheck hits with no corresponding SCA
// finding into findings of their own. That covers the Go standard library
// (which is never part of the dependency inventory) and modules the inventory
// missed. Severity is taken from the advisory's CVSS vector; when govulncheck
// omits it the finding keeps an empty severity instead of inventing one.
func addUnmatchedGovulncheck(findings []model.Finding, hits []govulncheck.Finding) ([]model.Finding, int) {
	added := 0
	for _, hit := range hits {
		if hit.OSVID == "" || anyFindingMatchesHit(findings, hit) {
			continue
		}
		level := model.ReachabilityModule
		if hit.Function != "" {
			level = model.ReachabilitySymbol
		}
		name := hit.Module
		if name == "" {
			name = "unknown-module"
		}
		title := fmt.Sprintf("%s in %s", hit.OSVID, name)
		if name == "stdlib" {
			title = fmt.Sprintf("%s in the Go standard library", hit.OSVID)
		}
		reachable := true
		evidence := map[string]any{"symbol_reachable": level == model.ReachabilitySymbol}
		if level == model.ReachabilityModule {
			evidence["module_reachable"] = true
		}
		if hit.Function != "" {
			evidence["symbol"] = hit.Function
		}
		if len(hit.CallPath) > 0 {
			evidence["call_path"] = strings.Join(hit.CallPath, " -> ")
		}
		refs := append([]string{hit.OSVID}, hit.Aliases...)
		findings = append(findings, model.Finding{
			Fingerprint:  model.Fingerprint("sca", "pkg:golang/"+name, hit.OSVID),
			Source:       model.SourceSCA,
			Type:         model.TypeVulnerableDependency,
			Title:        title,
			Description:  hit.Summary,
			Severity:     hit.Severity,
			Priority:     priority(hit.Severity, false, level),
			Reachability: level,
			Reachable:    &reachable,
			ExternalRefs: refs,
			CVSSScore:    hit.CVSSScore,
			CVSSVector:   hit.CVSSVector,
			FixVersion:   hit.FixedVersion,
			ToolVersion:  "govulncheck",
			Package: &model.PackageRef{
				Ecosystem: model.EcosystemGo,
				Name:      name,
				PURL:      "pkg:golang/" + name,
			},
			Evidence: evidence,
		})
		added++
	}
	return findings, added
}

// anyFindingMatchesHit reports whether a finding already covers the hit's
// vulnerability (by OSV ID or any alias).
func anyFindingMatchesHit(findings []model.Finding, hit govulncheck.Finding) bool {
	refs := append([]string{hit.OSVID}, hit.Aliases...)
	for _, f := range findings {
		if f.Package != nil && f.Package.Ecosystem == model.EcosystemGo {
			for _, ref := range refs {
				if slices.Contains(f.ExternalRefs, ref) {
					return true
				}
			}
		}
	}
	return false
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

// goModulePresent reports whether root contains a Go module or a Go workspace.
// govulncheck understands both go.mod and go.work; the latter covers every
// module listed in the workspace.
func goModulePresent(root string) bool {
	for _, name := range []string{"go.mod", "go.work"} {
		info, err := os.Stat(filepath.Join(root, name))
		if err == nil && !info.IsDir() {
			return true
		}
	}
	return false
}
