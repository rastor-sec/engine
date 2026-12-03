package engine

import (
	"reflect"
	"testing"

	"github.com/rastro-sec/engine/internal/model"
)

func reportWith(fps ...string) Report {
	report := Report{}
	for _, fp := range fps {
		report.Findings = append(report.Findings, model.Finding{Fingerprint: fp})
	}
	return report
}

func TestDiffReports(t *testing.T) {
	previous := reportWith("a", "b")
	current := reportWith("b", "c")

	diff := DiffReports(previous, current)
	if !reflect.DeepEqual(diff.New, []string{"c"}) {
		t.Errorf("new: %v", diff.New)
	}
	if !reflect.DeepEqual(diff.Resolved, []string{"a"}) {
		t.Errorf("resolved: %v", diff.Resolved)
	}
	if !reflect.DeepEqual(diff.Persistent, []string{"b"}) {
		t.Errorf("persistent: %v", diff.Persistent)
	}
	if !diff.HasChanges() {
		t.Error("diff should report changes")
	}
}

func TestDiffReportsNoChanges(t *testing.T) {
	report := reportWith("a", "b")
	diff := DiffReports(report, report)
	if diff.HasChanges() {
		t.Fatalf("same scans must not report changes: %+v", diff)
	}
	if len(diff.Persistent) != 2 {
		t.Fatalf("persistent: %+v", diff.Persistent)
	}
}

func TestDiffReportsEmptyPrevious(t *testing.T) {
	diff := DiffReports(Report{}, reportWith("x"))
	if !reflect.DeepEqual(diff.New, []string{"x"}) || len(diff.Resolved) != 0 {
		t.Fatalf("diff: %+v", diff)
	}
}
