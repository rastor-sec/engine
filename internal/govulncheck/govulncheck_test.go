package govulncheck

import (
	"testing"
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
    "summary": "Path traversal in example/mod"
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
`

func TestParseExtractsFindings(t *testing.T) {
	findings, err := Parse([]byte(sampleStream))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d: %+v", len(findings), findings)
	}
	first := findings[0]
	if first.OSVID != "GO-2026-0001" || first.Summary == "" {
		t.Errorf("osv metadata: %+v", first)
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
