package secrets

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/rastor-sec/engine/internal/model"
)

func TestNormalizeRedactsSecretValues(t *testing.T) {
	entries := []reportEntry{
		{RuleID: "generic-api-key", File: "/work/creds.env", StartLine: 3, EndLine: 3, Description: "Detected a Generic API Key"},
		{RuleID: "private-key", File: "/work/keys/server.pem", StartLine: 1, EndLine: 1, Description: "Private Key"},
	}
	findings := normalize(entries, "/work", "8.27.2")
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	first := findings[0]
	if first.Source != model.SourceSecrets || first.Type != model.TypeExposedSecret {
		t.Errorf("source/type: %+v", first)
	}
	if first.Evidence["file"] != "creds.env" || first.Evidence["line"] != 3 || first.Evidence["redacted"] != true {
		t.Errorf("redacted evidence: %+v", first.Evidence)
	}
	if first.Severity != model.SeverityHigh {
		t.Errorf("generic rule severity: %s", first.Severity)
	}
	if findings[1].Severity != model.SeverityCritical {
		t.Errorf("private key must be critical: %s", findings[1].Severity)
	}
	if first.Fingerprint == "" || len(first.Fingerprint) != 32 {
		t.Errorf("fingerprint: %q", first.Fingerprint)
	}

	// The serialized finding must not contain any secret material.
	raw, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	serialized := string(raw)
	for _, forbidden := range []string{"Match", "Secret", "secret\":", "token="} {
		if strings.Contains(serialized, forbidden) {
			t.Fatalf("serialized finding leaks secret material (%q): %s", forbidden, serialized)
		}
	}
}

func TestReportEntriesIgnoreSecretFields(t *testing.T) {
	// Even if the report contains Match/Secret fields, they are not decoded.
	raw := []byte(`[{"RuleID": "generic-api-key", "File": "/work/creds.env", "StartLine": 2,
		"Description": "x", "Match": "api_key=SUPERSECRET123", "Secret": "SUPERSECRET123"}]`)
	var entries []reportEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatal(err)
	}
	findings := normalize(entries, "/work", "v")
	if len(findings) != 1 {
		t.Fatalf("findings: %+v", findings)
	}
	serialized, _ := json.Marshal(findings[0])
	if strings.Contains(string(serialized), "SUPERSECRET123") {
		t.Fatalf("secret value leaked into finding: %s", serialized)
	}
}

func TestAvailable(t *testing.T) {
	if New("definitely-not-a-real-binary", 0).Available() {
		t.Fatal("missing binary must not be available")
	}
	// An existing file is reported as available even if it is not executable;
	// the runner then fails loudly instead of silently skipping.
	path := filepath.Join(t.TempDir(), "fake-gitleaks")
	if err := os.WriteFile(path, []byte(""), 0o755); err != nil {
		t.Fatal(err)
	}
	if !New(path, 0).Available() {
		t.Fatal("existing binary path must be available")
	}
}

func TestRunFailsWithoutBinary(t *testing.T) {
	_, err := New("definitely-not-a-real-binary", 0).Run(context.Background(), t.TempDir(), nil)
	if err == nil {
		t.Fatal("Run must fail when the binary is missing")
	}
	if !strings.Contains(err.Error(), "not found") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestVersionStartsEmpty(t *testing.T) {
	if version := New("gitleaks", 0).Version(); version != "" {
		t.Fatalf("version must be resolved lazily, got %q", version)
	}
}

func TestAllowlistConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".gitleaks-config.toml")
	if err := writeAllowlistConfig(path, []string{"tools", "web\\fixtures"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if !strings.Contains(content, "useDefault = true") {
		t.Fatalf("config must extend the default rules: %s", content)
	}
	if !strings.Contains(content, "tools") {
		t.Fatalf("config must exclude tools: %s", content)
	}
	// The generated regex must match excluded paths and cache directories.
	re := regexp.MustCompile(strings.Split(strings.Split(content, "paths = [")[1], "'")[1])
	for _, path := range []string{"tools/pg/x", "web/fixtures/creds.env", "node_modules/p.json", ".gomodcache/x"} {
		if !re.MatchString(path) {
			t.Errorf("allowlist must match %q", path)
		}
	}
	if re.MatchString("src/app.js") {
		t.Error("allowlist must not match regular sources")
	}
}

func TestGitleaksArgsRedact(t *testing.T) {
	args := gitleaksArgs("/work", "/tmp/config.toml", "/tmp/report.json")
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--redact=100") {
		t.Fatalf("gitleaks args must redact all secret values: %s", joined)
	}
	if !strings.Contains(joined, "--exit-code 0") {
		t.Fatalf("gitleaks must not fail the process on findings: %s", joined)
	}
}

func TestReportDirIsPrivateAndCleaned(t *testing.T) {
	parent := t.TempDir()
	dir, cleanup, err := newReportDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(dir) != parent {
		t.Fatalf("report dir must live under the work dir: %s", dir)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			t.Fatalf("report dir must be private, got %o", perm)
		}
	}
	cleanup()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("report dir must be removed after the scan, stat err: %v", err)
	}
}

func TestAllowlistConfigIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gitleaks.toml")
	if err := writeAllowlistConfig(path, nil); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm&0o077 != 0 {
			t.Fatalf("config must be private, got %o", perm)
		}
	}
}

// TestRunWithRealGitleaks exercises the runner end-to-end when a Gitleaks
// binary is provided via GITLEAKS_PATH.
func TestRunWithRealGitleaks(t *testing.T) {
	path := os.Getenv("GITLEAKS_PATH")
	if path == "" {
		t.Skip("set GITLEAKS_PATH to run the real Gitleaks test")
	}
	scanner := New(path, 0)
	if !scanner.Available() {
		t.Skipf("gitleaks not found at %q", path)
	}
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, "creds.env"),
		[]byte("api_key = \"5f4dcc3b5aa765d61d8327deb882cf99a1b2c3d4e5f60718293a4b5c6d7e8f9\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	findings, err := scanner.Run(context.Background(), workDir, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) == 0 {
		t.Fatal("expected at least one finding")
	}
	if findings[0].Evidence["file"] != "creds.env" {
		t.Errorf("evidence: %+v", findings[0].Evidence)
	}
	if _, err := os.Stat(filepath.Join(workDir, ".gitleaks-report.json")); !os.IsNotExist(err) {
		t.Fatal("the raw report (with secret values) must be removed after parsing")
	}
	entries, err := os.ReadDir(workDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "gitleaks-") {
			t.Fatalf("private report directory left behind: %s", entry.Name())
		}
	}
	raw, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "5f4dcc3b5aa765d61d8327deb882cf99") {
		t.Fatal("secret material leaked into the findings")
	}
	_ = fmt.Sprint(findings[0].Title)
}
