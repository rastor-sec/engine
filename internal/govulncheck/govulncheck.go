// Package govulncheck runs the official Go vulnerability scanner and extracts
// symbol-level reachability.
//
// govulncheck reports vulnerabilities with the exact call path from an entry
// point (main, test, or exported function) to the vulnerable symbol. That is a
// much stronger signal than package imports: the vulnerability is reachable
// only when the code actually calls it.
//
// The tool's JSON output is a stream of concatenated JSON objects (config, SBOM,
// OSV entries and findings), so it is decoded with json.Decoder rather than by
// line.
package govulncheck

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/rastor-sec/engine/internal/cvss"
	"github.com/rastor-sec/engine/internal/model"
)

// defaultTimeout bounds one govulncheck execution.
const defaultTimeout = 10 * time.Minute

// Scanner runs the govulncheck binary.
type Scanner struct {
	// Path is the govulncheck binary.
	Path string
	// Timeout bounds one execution.
	Timeout time.Duration
}

// New creates a scanner. A non-positive timeout applies the default.
func New(path string, timeout time.Duration) *Scanner {
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	if path == "" {
		path = "govulncheck"
	}
	return &Scanner{Path: path, Timeout: timeout}
}

// Available reports whether the binary can be executed.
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

// Finding is one symbol-level vulnerability reported by govulncheck.
type Finding struct {
	OSVID        string
	Aliases      []string
	Summary      string
	FixedVersion string
	// Module is the vulnerable module path.
	Module string
	// Version is the vulnerable module version reported by govulncheck.
	Version string
	// Package is the vulnerable package.
	Package string
	// Function is the vulnerable symbol (empty when the finding is
	// module-level rather than symbol-level).
	Function string
	// CallPath lists the functions from the entry point to the vulnerable
	// symbol, outermost first.
	CallPath []string
	// Severity, CVSSScore and CVSSVector come from the advisory when the OSV
	// record carries a CVSS vector. Go stdlib advisories sometimes omit it,
	// in which case Severity is empty and callers must not invent one.
	Severity   model.Severity
	CVSSScore  *float64
	CVSSVector string
}

// wireOSV is the subset of an OSV entry emitted by govulncheck.
type wireOSV struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Summary  string   `json:"summary"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
}

// wireTraceFrame is one frame of a govulncheck trace.
type wireTraceFrame struct {
	Module   string `json:"module"`
	Version  string `json:"version"`
	Package  string `json:"package"`
	Function string `json:"function"`
}

type wireFinding struct {
	OSV          string           `json:"osv"`
	FixedVersion string           `json:"fixed_version"`
	Trace        []wireTraceFrame `json:"trace"`
}

// Run scans the Go module rooted at root and returns symbol-level findings.
func (s *Scanner) Run(ctx context.Context, root string) ([]Finding, error) {
	if !s.Available() {
		return nil, fmt.Errorf("govulncheck binary not found at %q", s.Path)
	}
	ctx, cancel := context.WithTimeout(ctx, s.Timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, s.Path, "-json", "./...")
	cmd.Dir = root
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("govulncheck timed out: %w", ctx.Err())
		}
		// govulncheck exits with status 3 when vulnerabilities are found; that
		// is a successful scan, not a failure.
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 3 {
			message := strings.TrimSpace(stderr.String())
			if message == "" {
				message = strings.TrimSpace(stdout.String())
			}
			if message == "" {
				message = err.Error()
			}
			return nil, fmt.Errorf("govulncheck: %s", message)
		}
	}
	return Parse(stdout.Bytes())
}

// Parse decodes the govulncheck JSON stream into findings.
func Parse(data []byte) ([]Finding, error) {
	osvByID := map[string]wireOSV{}
	var rawFindings []wireFinding

	decoder := json.NewDecoder(bytes.NewReader(data))
	for {
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("parse govulncheck output: %w", err)
		}
		var probe struct {
			OSV     *wireOSV     `json:"osv"`
			Finding *wireFinding `json:"finding"`
		}
		if err := json.Unmarshal(value, &probe); err != nil {
			continue // config/SBOM/progress objects are not needed here
		}
		if probe.OSV != nil && probe.OSV.ID != "" {
			osvByID[probe.OSV.ID] = *probe.OSV
		}
		if probe.Finding != nil && probe.Finding.OSV != "" {
			rawFindings = append(rawFindings, *probe.Finding)
		}
	}

	// govulncheck emits one finding object per trace. A single advisory can
	// appear first as a module-level hit and later with a full symbol trace, so
	// entries are merged per advisory and module; keeping the first one would
	// silently downgrade the evidence to "module imported".
	out := make([]Finding, 0, len(rawFindings))
	index := make(map[string]int, len(rawFindings))
	for _, raw := range rawFindings {
		module := ""
		if len(raw.Trace) > 0 {
			module = raw.Trace[0].Module
		}
		key := raw.OSV + "\x00" + module
		if idx, ok := index[key]; ok {
			if len(raw.Trace) > 0 {
				if out[idx].Version == "" {
					out[idx].Version = raw.Trace[0].Version
				}
				if out[idx].Package == "" {
					out[idx].Package = raw.Trace[0].Package
				}
			}
			if out[idx].Function == "" && symbolTrace(raw.Trace) {
				out[idx].Function = raw.Trace[0].Function
				out[idx].CallPath = traceCallPath(raw.Trace)
			}
			continue
		}
		finding := Finding{OSVID: raw.OSV, FixedVersion: raw.FixedVersion}
		if osv, ok := osvByID[raw.OSV]; ok {
			finding.Aliases = osv.Aliases
			finding.Summary = osv.Summary
			for _, entry := range osv.Severity {
				if entry.Type != "CVSS_V3" || entry.Score == "" {
					continue
				}
				vector, err := cvss.Parse(entry.Score)
				if err != nil {
					continue
				}
				score := vector.BaseScore()
				finding.CVSSVector = entry.Score
				finding.CVSSScore = &score
				finding.Severity = model.SeverityFromCVSS(score)
				break
			}
		}
		// govulncheck traces run from the vulnerable symbol (first frame) to the
		// caller (last frame). Only a trace with more than one frame proves the
		// vulnerable symbol is called; a single frame means the module is merely
		// imported.
		if len(raw.Trace) > 0 {
			finding.Module = raw.Trace[0].Module
			finding.Version = raw.Trace[0].Version
			finding.Package = raw.Trace[0].Package
		}
		if symbolTrace(raw.Trace) {
			finding.Function = raw.Trace[0].Function
			finding.CallPath = traceCallPath(raw.Trace)
		}
		index[key] = len(out)
		out = append(out, finding)
	}
	return out, nil
}

// symbolTrace reports whether the trace proves the vulnerable symbol is called.
func symbolTrace(trace []wireTraceFrame) bool {
	return len(trace) > 1 && trace[0].Function != ""
}

// traceCallPath orders frames from the caller to the vulnerable symbol.
func traceCallPath(trace []wireTraceFrame) []string {
	path := make([]string, 0, len(trace))
	for i := len(trace) - 1; i >= 0; i-- {
		if trace[i].Function != "" {
			path = append(path, trace[i].Function)
		}
	}
	return path
}
