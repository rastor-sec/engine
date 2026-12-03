// Package secrets runs Gitleaks and normalizes findings.
//
// Redaction is structural: the secret value (the "Match"/"Secret" fields of the
// Gitleaks report) is never copied into the finding model, logs or artifacts.
// Only the rule, file and line are retained as evidence.
package secrets

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/rastor-sec/engine/internal/model"
	"github.com/rastor-sec/engine/internal/pathfilter"
)

// defaultTimeout bounds a single Gitleaks execution.
const defaultTimeout = 5 * time.Minute

// Scanner runs the Gitleaks binary over a workspace.
type Scanner struct {
	// Path is the Gitleaks binary (name on PATH or absolute path).
	Path string
	// Timeout bounds one execution.
	Timeout time.Duration
	// WorkDir is where the private report directory is created. It must be
	// writable; scanned sources may be read-only (CI checkouts). Defaults to a
	// temporary directory when empty. The report and generated config live in a
	// 0700 subdirectory that is removed after parsing.
	WorkDir string

	versionOnce sync.Once
	version     string
}

// New creates a secret scanner. A zero timeout applies the default.
func New(path string, timeout time.Duration) *Scanner {
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	return &Scanner{Path: path, Timeout: timeout}
}

// Available reports whether the Gitleaks binary can be executed.
func (s *Scanner) Available() bool {
	if s == nil || s.Path == "" {
		return false
	}
	if _, err := os.Stat(s.Path); err == nil {
		return true
	}
	_, err := exec.LookPath(s.Path)
	return err == nil
}

// reportEntry is the subset of the Gitleaks JSON report we consume. The
// Match/Secret fields are intentionally not decoded.
type reportEntry struct {
	Description string `json:"Description"`
	StartLine   int    `json:"StartLine"`
	EndLine     int    `json:"EndLine"`
	File        string `json:"File"`
	RuleID      string `json:"RuleID"`
}

// defaultIgnoredDirs are never scanned: caches, dependency stores and the
// engine's own work directory.
var defaultIgnoredDirs = []string{
	".gomodcache", ".gocache", ".gopath", ".npm-cache", ".pnpm-store",
	"node_modules", "vendor", ".venv", "venv", "__pycache__", ".rastor-work",
	".git",
}

// Run executes Gitleaks over workDir and returns normalized findings.
//
// excludes are relative path prefixes skipped via a generated Gitleaks config
// (Gitleaks has no path-exclude flag; it only supports allowlist regexes). The
// config extends the default rules, so detection quality is unchanged.
func (s *Scanner) Run(ctx context.Context, workDir string, excludes []string) ([]model.Finding, error) {
	if !s.Available() {
		return nil, fmt.Errorf("gitleaks binary not found at %q", s.Path)
	}
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()

	reportDir, cleanup, err := newReportDir(s.WorkDir)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	reportPath := filepath.Join(reportDir, "report.json")
	configPath := filepath.Join(reportDir, "gitleaks.toml")
	if err := writeAllowlistConfig(configPath, excludes); err != nil {
		return nil, fmt.Errorf("gitleaks config: %w", err)
	}

	cmd := exec.CommandContext(ctx, s.Path, gitleaksArgs(workDir, configPath, reportPath)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("gitleaks timed out: %w", ctx.Err())
		}
		return nil, fmt.Errorf("gitleaks: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	s.resolveVersion(ctx)

	// Gitleaks may create the report with the process umask; tighten it before
	// reading. The containing directory is already 0700.
	_ = os.Chmod(reportPath, 0o600)
	data, err := os.ReadFile(reportPath)
	if err != nil {
		return nil, fmt.Errorf("gitleaks report not readable: %w", err)
	}
	var entries []reportEntry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("gitleaks report is invalid: %w", err)
	}
	return normalize(entries, workDir, s.Version()), nil
}

// Version returns the resolved Gitleaks version (empty until Run resolves it).
func (s *Scanner) Version() string {
	return s.version
}

func (s *Scanner) resolveVersion(ctx context.Context) {
	s.versionOnce.Do(func() {
		out, err := exec.CommandContext(ctx, s.Path, "version").Output()
		if err != nil {
			s.version = "unknown"
			return
		}
		s.version = strings.TrimSpace(string(out))
	})
}

// newReportDir creates a private (0700) directory for the Gitleaks report and
// config, under workDir when provided or under the system temp directory
// otherwise. The returned cleanup removes it and everything inside.
func newReportDir(workDir string) (string, func(), error) {
	if workDir != "" {
		if err := os.MkdirAll(workDir, 0o755); err != nil {
			return "", nil, fmt.Errorf("gitleaks work dir: %w", err)
		}
	}
	dir, err := os.MkdirTemp(workDir, "gitleaks-*")
	if err != nil {
		return "", nil, fmt.Errorf("gitleaks report dir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		os.RemoveAll(dir)
		return "", nil, fmt.Errorf("gitleaks report dir permissions: %w", err)
	}
	return dir, func() { os.RemoveAll(dir) }, nil
}

// gitleaksArgs builds the detect invocation. --redact=100 keeps secret values
// out of the report file itself; the parser ignores them in any case.
func gitleaksArgs(workDir, configPath, reportPath string) []string {
	return []string{
		"detect",
		"--source", workDir,
		"--no-git",
		"--config", configPath,
		"--report-format", "json",
		"--report-path", reportPath,
		"--exit-code", "0",
		"--redact=100",
	}
}

// writeAllowlistConfig generates a Gitleaks config that extends the default
// rules with a path allowlist covering excludes and standard cache dirs.
func writeAllowlistConfig(path string, excludes []string) error {
	prefixes := make([]string, 0, len(defaultIgnoredDirs)+len(excludes)+1)
	prefixes = append(prefixes, defaultIgnoredDirs...)
	prefixes = append(prefixes, excludes...)
	prefixes = append(prefixes, ".gitleaks-config.toml")
	filter := pathfilter.New(prefixes)
	content := "[extend]\nuseDefault = true\n\n[allowlist]\npaths = [\n  '" + filter.Regex() + "',\n]\n"
	return os.WriteFile(path, []byte(content), 0o600)
}

// normalize converts report entries into findings with redacted evidence.
func normalize(entries []reportEntry, workDir, toolVersion string) []model.Finding {
	findings := make([]model.Finding, 0, len(entries))
	for _, entry := range entries {
		rel := entry.File
		if abs, err := filepath.Rel(workDir, entry.File); err == nil {
			rel = filepath.ToSlash(abs)
		}
		findings = append(findings, model.Finding{
			Fingerprint:  model.Fingerprint("secrets", entry.RuleID, rel),
			Source:       model.SourceSecrets,
			Type:         model.TypeExposedSecret,
			Title:        fmt.Sprintf("Exposed secret (%s) in %s", entry.RuleID, rel),
			Description:  entry.Description,
			Severity:     severityForRule(entry.RuleID),
			Priority:     priorityForRule(entry.RuleID),
			ExternalRefs: []string{entry.RuleID},
			ToolVersion:  toolVersion,
			Evidence: map[string]any{
				"file":     rel,
				"line":     entry.StartLine,
				"end_line": entry.EndLine,
				"rule_id":  entry.RuleID,
				"redacted": true,
			},
		})
	}
	return findings
}

// severityForRule maps a Gitleaks rule to a severity. Private keys are the only
// escalated category; every other secret is reported as high by default, which
// is deliberately conservative rather than guessed.
func severityForRule(ruleID string) model.Severity {
	lower := strings.ToLower(ruleID)
	switch {
	case strings.Contains(lower, "private-key"), strings.Contains(lower, "private_key"):
		return model.SeverityCritical
	default:
		return model.SeverityHigh
	}
}

// priorityForRule mirrors severityForRule in the 0-100 priority scale.
func priorityForRule(ruleID string) int {
	if severityForRule(ruleID) == model.SeverityCritical {
		return 100
	}
	return 80
}
