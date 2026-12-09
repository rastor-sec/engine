package govulncheck

import (
	"testing"

	"github.com/rastor-sec/engine/internal/model"
)

// The JSON below intentionally reproduces govulncheck's concatenated
// pretty-printed stream (multiple objects, not one per line).
const sampleStream = `{
  "config": {
    "protocol_version": "v1.0.0",
    "scanner_name": "govulncheck",
    "scanner_version": "v1.9.0",
    "scan_level": "symbol"
  }
}
{
  "SBOM": {
    "go_version": "go1.27.0",
    "modules": [
      {"path": "github.com/example/app"},
      {"path": "github.com/go-chi/chi/v5", "version": "v5.5.0"}
    ]
  }
}
{
  "progress": {"message": "Scanning your code and 0 other packages"}
}
{
  "osv": {
    "id": "GO-2026-0001",
    "aliases": ["CVE-2026-11111", "GHSA-aaaa-bbbb-cccc"],
    "summary": "Path traversal in example/mod",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
  }
}
{
  "finding": {
    "osv": "GO-2026-0001",
    "fixed_version": "v5.5.1",
    "trace": [
      {"module": "github.com/go-chi/chi/v5", "package": "github.com/go-chi/chi/v5/middleware", "function": "middleware.Bar"},
      {"module": "github.com/go-chi/chi/v5", "package": "github.com/go-chi/chi/v5/middleware", "function": "middleware.Foo"},
      {"module": "github.com/example/app", "package": "github.com/example/app", "function": "main"}
    ]
  }
}
{
  "finding": {
    "osv": "GO-2026-0002",
    "fixed_version": "v5.5.2",
    "trace": [
      {"module": "github.com/example/app", "package": "github.com/example/app", "function": "main"}
    ]
  }
}
{
  "osv": {
    "id": "GO-2026-0003",
    "aliases": ["CVE-2026-22222"],
    "summary": "Improper input validation in archive/zip"
  }
}
{
  "finding": {
    "osv": "GO-2026-0003",
    "trace": [
      {"module": "stdlib", "package": "archive/zip", "function": "OpenReader"},
      {"module": "github.com/example/app", "package": "github.com/example/app", "function": "main"}
    ]
  }
}
`

func TestParseExtractsFindings(t *testing.T) {
	findings, err := Parse([]byte(sampleStream))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(findings), findings)
	}
	first := findings[0]
	if first.OSVID != "GO-2026-0001" || first.Summary == "" {
		t.Errorf("osv metadata: %+v", first)
	}
	if first.Severity != model.SeverityCritical || first.CVSSScore == nil || *first.CVSSScore != 9.8 {
		t.Errorf("cvss severity: %q %v", first.Severity, first.CVSSScore)
	}
	if first.CVSSVector == "" {
		t.Errorf("cvss vector missing")
	}
	if len(first.Aliases) != 2 || first.Aliases[0] != "CVE-2026-11111" {
		t.Errorf("aliases: %+v", first.Aliases)
	}
	if first.FixedVersion != "v5.5.1" {
		t.Errorf("fix: %q", first.FixedVersion)
	}
	if first.Module != "github.com/go-chi/chi/v5" || first.Package != "github.com/go-chi/chi/v5/middleware" {
		t.Errorf("module/package: %q %q", first.Module, first.Package)
	}
	if first.Function != "middleware.Bar" {
		t.Errorf("vulnerable symbol: %q", first.Function)
	}
	// Call path runs from the entry point to the vulnerable symbol.
	if len(first.CallPath) != 3 || first.CallPath[0] != "main" || first.CallPath[2] != "middleware.Bar" {
		t.Errorf("call path: %+v", first.CallPath)
	}
	// A single-frame trace only proves the package is imported: no symbol.
	if findings[1].Function != "" || len(findings[1].CallPath) != 0 {
		t.Errorf("module-level finding must not claim a symbol: %+v", findings[1])
	}
	// A stdlib advisory without a CVSS vector must not invent a severity.
	stdlib := findings[2]
	if stdlib.Module != "stdlib" || stdlib.Package != "archive/zip" || stdlib.Function != "OpenReader" {
		t.Errorf("stdlib finding: %+v", stdlib)
	}
	if stdlib.Severity != "" || stdlib.CVSSScore != nil || stdlib.CVSSVector != "" {
		t.Errorf("stdlib severity must stay unknown when OSV omits it: %+v", stdlib)
	}
}

func TestParseMergesTracesForSameAdvisory(t *testing.T) {
	// govulncheck emits one finding object per trace; a module-level hit and a
	// symbol trace for the same advisory must collapse into one finding that
	// keeps the strongest evidence.
	const stream = `{
  "osv": {"id": "GO-2026-0009", "summary": "Crash in example/mod"}
}
{
  "finding": {
    "osv": "GO-2026-0009",
    "fixed_version": "v1.2.4",
    "trace": [{"module": "example.com/mod", "version": "v1.2.3"}]
  }
}
{
  "finding": {
    "osv": "GO-2026-0009",
    "fixed_version": "v1.2.4",
    "trace": [
      {"module": "example.com/mod", "package": "example.com/mod/pkg", "function": "pkg.Boom"},
      {"module": "example.com/app", "package": "example.com/app", "function": "main"}
    ]
  }
}
`
	findings, err := Parse([]byte(stream))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected one merged finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Function != "pkg.Boom" {
		t.Fatalf("symbol trace must win over module-level hit: %+v", findings[0])
	}
	if findings[0].Version != "v1.2.3" {
		t.Fatalf("merged finding must keep the module version: %+v", findings[0])
	}
	if len(findings[0].CallPath) != 2 || findings[0].CallPath[0] != "main" {
		t.Fatalf("call path: %+v", findings[0].CallPath)
	}
}

func TestParseEmptyStream(t *testing.T) {
	findings, err := Parse(nil)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("findings: %+v", findings)
	}
}

func TestParseRejectsGarbage(t *testing.T) {
	if _, err := Parse([]byte("not json")); err == nil {
		t.Fatal("expected a parse error")
	}
}

func TestAvailable(t *testing.T) {
	if New("definitely-not-a-real-binary", 0).Available() {
		t.Fatal("missing binary must not be available")
	}
}
