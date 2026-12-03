package threatintel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rastro-sec/engine/internal/model"
)

func finding(refs ...string) model.Finding {
	return model.Finding{
		Fingerprint:  "fp-" + refs[0],
		Source:       model.SourceSCA,
		Type:         model.TypeVulnerableDependency,
		Title:        "test",
		Severity:     model.SeverityHigh,
		Priority:     88,
		ExternalRefs: refs,
	}
}

// fakeServices serves an EPSS API and a KEV feed with request counters.
func fakeServices(t *testing.T, epss float64, kev []string, epssStatus int) (*httptest.Server, *httptest.Server, *int64, *int64) {
	t.Helper()
	var epssCalls, kevCalls int64
	epssSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&epssCalls, 1)
		if epssStatus != http.StatusOK {
			w.WriteHeader(epssStatus)
			return
		}
		row := map[string]string{"cve": "CVE-2021-0001", "epss": "0"}
		_ = epss
		if r.URL.Query().Get("cve") != "" {
			row["epss"] = formatFloat(epss)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{row}})
	}))
	t.Cleanup(epssSrv.Close)
	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&kevCalls, 1)
		vulns := make([]map[string]string, 0, len(kev))
		for _, c := range kev {
			vulns = append(vulns, map[string]string{"cveID": c})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"vulnerabilities": vulns})
	}))
	t.Cleanup(kevSrv.Close)
	return epssSrv, kevSrv, &epssCalls, &kevCalls
}

func formatFloat(v float64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestEnrichAnnotationsAndPriority(t *testing.T) {
	epssSrv, kevSrv, _, _ := fakeServices(t, 0.72, []string{"CVE-2021-0001"}, http.StatusOK)
	enricher := New(epssSrv.URL, kevSrv.URL, t.TempDir(), time.Hour)

	findings := []model.Finding{finding("CVE-2021-0001", "GHSA-test")}
	warnings := enricher.Enrich(context.Background(), findings)
	if len(warnings) != 0 {
		t.Fatalf("warnings: %v", warnings)
	}
	if findings[0].EPSS == nil || *findings[0].EPSS != 0.72 {
		t.Fatalf("EPSS: %v", findings[0].EPSS)
	}
	if !findings[0].KEV {
		t.Fatal("KEV must be set")
	}
	// KEV floor 95, then EPSS escalation 109 -> capped 100.
	if findings[0].Priority != 100 {
		t.Fatalf("priority: %d", findings[0].Priority)
	}
}

func TestEnrichSkipsWithoutCVEs(t *testing.T) {
	epssSrv, kevSrv, epssCalls, kevCalls := fakeServices(t, 0.9, nil, http.StatusOK)
	enricher := New(epssSrv.URL, kevSrv.URL, t.TempDir(), time.Hour)
	findings := []model.Finding{finding("GHSA-test")}
	if warnings := enricher.Enrich(context.Background(), findings); len(warnings) != 0 {
		t.Fatalf("warnings: %v", warnings)
	}
	if findings[0].EPSS != nil || findings[0].KEV {
		t.Fatal("findings without CVE must not be enriched")
	}
	if atomic.LoadInt64(epssCalls) != 0 || atomic.LoadInt64(kevCalls) != 0 {
		t.Fatal("no feed requests should be made")
	}
}

func TestEnrichCachesResults(t *testing.T) {
	epssSrv, kevSrv, epssCalls, kevCalls := fakeServices(t, 0.3, []string{"CVE-2021-0001"}, http.StatusOK)
	enricher := New(epssSrv.URL, kevSrv.URL, t.TempDir(), time.Hour)
	findings := []model.Finding{finding("CVE-2021-0001")}

	enricher.Enrich(context.Background(), findings)
	firstEpss := atomic.LoadInt64(epssCalls)
	firstKev := atomic.LoadInt64(kevCalls)

	findings = []model.Finding{finding("CVE-2021-0001")}
	enricher.Enrich(context.Background(), findings)
	if atomic.LoadInt64(epssCalls) != firstEpss || atomic.LoadInt64(kevCalls) != firstKev {
		t.Fatal("second enrichment must be served from cache")
	}
	if findings[0].EPSS == nil || *findings[0].EPSS != 0.3 {
		t.Fatalf("cached EPSS: %v", findings[0].EPSS)
	}
}

func TestEnrichWarnsWhenFeedsUnavailable(t *testing.T) {
	epssSrv, kevSrv, _, _ := fakeServices(t, 0.9, nil, http.StatusInternalServerError)
	enricher := New(epssSrv.URL, kevSrv.URL, t.TempDir(), time.Hour)
	findings := []model.Finding{finding("CVE-2021-0001")}
	warnings := enricher.Enrich(context.Background(), findings)
	if len(warnings) != 1 {
		t.Fatalf("expected an EPSS warning, got %v", warnings)
	}
	if findings[0].EPSS != nil {
		t.Fatal("unavailable feed must not set values")
	}
}

func TestEnrichChunksEPSSRequests(t *testing.T) {
	var calls int64
	epssSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&calls, 1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{}})
	}))
	t.Cleanup(epssSrv.Close)
	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"vulnerabilities": []map[string]string{}})
	}))
	t.Cleanup(kevSrv.Close)

	enricher := New(epssSrv.URL, kevSrv.URL, t.TempDir(), time.Hour)
	enricher.sleep = func(time.Duration) {}
	var findings []model.Finding
	for i := 0; i < 120; i++ {
		findings = append(findings, finding(cve(i)))
	}
	enricher.Enrich(context.Background(), findings)
	// 120 CVEs at 50 per chunk => 3 requests.
	if got := atomic.LoadInt64(&calls); got != 3 {
		t.Fatalf("expected 3 EPSS requests, got %d", got)
	}
}

func cve(i int) string {
	digits := []byte{byte('0' + (i/100)%10), byte('0' + (i/10)%10), byte('0' + i%10)}
	return "CVE-2021-" + string(digits)
}
