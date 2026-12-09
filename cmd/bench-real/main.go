// Command bench-real scans pinned open-source repositories and checks them
// against ground-truth expectations.
//
// Unlike cmd/bench it uses the live OSV API and clones real repositories, so it
// is a slow, network-bound benchmark. It is intentionally not part of CI; run
// it manually or in a nightly workflow.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/rastor-sec/engine/internal/config"
	"github.com/rastor-sec/engine/internal/engine"
)

type repoSpec struct {
	Name string `json:"name"`
	Repo string `json:"repo"`
	// Commit pins the repository state that the expectations were written for.
	Commit string `json:"commit"`
	// MustFind are advisory identifiers the scan must report.
	MustFind []string `json:"must_find"`
	// MustNotFind are identifiers that must not appear (false positives).
	MustNotFind []string `json:"must_not_find"`
	// Reachability asserts the evidence level for identifiers in MustFind.
	Reachability map[string]string `json:"reachability"`
}

type repoResult struct {
	Name                 string   `json:"name"`
	Commit               string   `json:"commit"`
	Findings             int      `json:"findings"`
	Dependencies         int      `json:"dependencies"`
	Missing              []string `json:"missing,omitempty"`
	Unexpected           []string `json:"unexpected,omitempty"`
	ReachabilityMismatch []string `json:"reachability_mismatch,omitempty"`
	ReachabilityExact    int      `json:"reachability_exact"`
	ReachabilityChecked  int      `json:"reachability_checked"`
	Ok                   bool     `json:"ok"`
}

const repoTimeout = 20 * time.Minute

func main() {
	reposPath := flag.String("repos", "benchmark/repos.json", "path to the repository list")
	jsonOut := flag.Bool("json", false, "emit the results as JSON")
	flag.Parse()

	data, err := os.ReadFile(*reposPath)
	if err != nil {
		fatal(err)
	}
	var repos []repoSpec
	if err := json.Unmarshal(data, &repos); err != nil {
		fatal(err)
	}

	results := make([]repoResult, 0, len(repos))
	ok := true
	for _, repo := range repos {
		result := runRepo(repo)
		results = append(results, result)
		ok = ok && result.Ok
		fmt.Fprintf(os.Stderr, "%s: findings=%d deps=%d missing=%v unexpected=%v mismatch=%v\n",
			repo.Name, result.Findings, result.Dependencies, result.Missing, result.Unexpected, result.ReachabilityMismatch)
	}

	if *jsonOut {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		_ = encoder.Encode(results)
	} else {
		printTable(results)
	}
	if !ok {
		os.Exit(1)
	}
}

func runRepo(repo repoSpec) repoResult {
	result := repoResult{Name: repo.Name, Commit: repo.Commit, Ok: true}
	ctx, cancel := context.WithTimeout(context.Background(), repoTimeout)
	defer cancel()

	work, err := os.MkdirTemp("", "rastor-real-"+repo.Name+"-")
	if err != nil {
		result.Missing = append(result.Missing, fmt.Sprintf("temp dir: %v", err))
		result.Ok = false
		return result
	}
	defer os.RemoveAll(work)

	for _, step := range [][]string{
		{"git", "init", "-q"},
		{"git", "remote", "add", "origin", repo.Repo},
		{"git", "fetch", "-q", "--depth", "1", "origin", repo.Commit},
		{"git", "-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD"},
	} {
		cmd := exec.CommandContext(ctx, step[0], step[1:]...)
		cmd.Dir = work
		if output, err := cmd.CombinedOutput(); err != nil {
			result.Missing = append(result.Missing, fmt.Sprintf("clone %s: %v %s", strings.Join(step, " "), err, strings.TrimSpace(string(output))))
			result.Ok = false
			return result
		}
	}

	cfg := config.Default()
	cfg.WorkDir = filepath.Join(work, ".work")
	cfg.SecretsEnabled = false
	cfg.ThreatIntelEnabled = false
	cfg.GovulncheckEnabled = false
	cfg.JSSymbolsEnabled = true

	report, err := engine.New(cfg).Scan(ctx, work, nil)
	if err != nil {
		result.Missing = append(result.Missing, fmt.Sprintf("scan: %v", err))
		result.Ok = false
		return result
	}
	result.Findings = len(report.Findings)
	result.Dependencies = len(report.Inventory.Dependencies)

	for _, ref := range repo.MustFind {
		found := false
		for _, finding := range report.Findings {
			if contains(finding.ExternalRefs, ref) {
				found = true
				break
			}
		}
		if !found {
			result.Missing = append(result.Missing, ref)
			result.Ok = false
		}
	}
	for _, ref := range repo.MustNotFind {
		for _, finding := range report.Findings {
			if contains(finding.ExternalRefs, ref) {
				result.Unexpected = append(result.Unexpected, ref)
				result.Ok = false
				break
			}
		}
	}
	for ref, want := range repo.Reachability {
		result.ReachabilityChecked++
		matched := false
		for _, finding := range report.Findings {
			if !contains(finding.ExternalRefs, ref) {
				continue
			}
			matched = true
			if string(finding.Reachability) == want {
				result.ReachabilityExact++
			} else {
				result.ReachabilityMismatch = append(result.ReachabilityMismatch,
					fmt.Sprintf("%s: got %s want %s", ref, finding.Reachability, want))
				result.Ok = false
			}
			break
		}
		if !matched {
			result.Missing = append(result.Missing, "reachability:"+ref)
			result.Ok = false
		}
	}
	return result
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func printTable(results []repoResult) {
	fmt.Printf("%-24s %9s %5s %9s %8s %s\n", "repo", "findings", "deps", "missing", "mismatch", "reachability")
	for _, result := range results {
		fmt.Printf("%-24s %9d %5d %9d %8d %d/%d %v\n",
			result.Name, result.Findings, result.Dependencies, len(result.Missing),
			len(result.ReachabilityMismatch), result.ReachabilityExact, result.ReachabilityChecked,
			status(result.Ok))
	}
}

func status(ok bool) string {
	if ok {
		return "OK"
	}
	return "FAIL"
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "bench-real:", err)
	os.Exit(2)
}
