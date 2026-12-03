package engine

import (
	"context"
	"testing"
)

func TestScanWithOptionsEmitsProgress(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "requirements.txt", "flask==2.2.5\n")
	srv := fakeOSV(t)
	cfg := testConfig(t, srv.URL)

	var events []string
	report, err := NewWithCache(cfg, nil).ScanWithOptions(context.Background(), ScanOptions{
		Path: root,
		OnProgress: func(ev ProgressEvent) {
			if ev.Phase == "" || ev.Message == "" {
				t.Errorf("empty progress event: %+v", ev)
			}
			events = append(events, ev.Phase)
		},
	})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(events) == 0 {
		t.Fatal("no progress events emitted")
	}
	if events[0] != "inventory" {
		t.Fatalf("first event must be inventory: %v", events)
	}
	if events[len(events)-1] != "done" {
		t.Fatalf("last event must be done: %v", events)
	}
	seen := map[string]bool{}
	for _, e := range events {
		seen[e] = true
	}
	for _, want := range []string{"inventory", "sca", "reachability", "done"} {
		if !seen[want] {
			t.Errorf("missing phase %q in %v", want, events)
		}
	}
	if report.Stats.Findings != len(report.Findings) {
		t.Fatalf("stats mismatch")
	}
}
