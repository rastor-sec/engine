package osv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rastor-sec/engine/internal/model"
)

func dep(eco model.Ecosystem, name, version string) model.Dependency {
	purl := "pkg:" + string(eco) + "/" + name + "@" + version
	return model.Dependency{Ecosystem: eco, Name: name, Version: version, PURL: purl}
}

type fakeOSVServer struct {
	srv         *httptest.Server
	batchCalls  int64
	detailCalls int64
}

// fakeOSV mimics the real OSV API: the batch endpoint returns identifiers only,
// and details are served from /v1/vulns/{id}.
func fakeOSV(
	t *testing.T,
	idsFor func(name, version string) []string,
	details map[string]map[string]any,
	failFirstBatch bool,
) *fakeOSVServer {
	t.Helper()
	fake := &fakeOSVServer{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		if failFirstBatch && atomic.AddInt64(&fake.batchCalls, 1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		atomic.AddInt64(&fake.batchCalls, 1)
		var req osvBatchRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		results := make([]map[string]any, 0, len(req.Queries))
		for _, q := range req.Queries {
			vulns := make([]map[string]any, 0, 2)
			for _, id := range idsFor(q.Package.Name, q.Version) {
				vulns = append(vulns, map[string]any{"id": id, "modified": "2026-01-01T00:00:00Z"})
			}
			results = append(results, map[string]any{"vulns": vulns})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	})
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&fake.detailCalls, 1)
		detail, ok := details[r.PathValue("id")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(detail)
	})
	fake.srv = httptest.NewServer(mux)
	t.Cleanup(fake.srv.Close)
	return fake
}

func lodashDetail() map[string]any {
	return map[string]any{
		"id":      "GHSA-35jh-r3h4-6jhm",
		"aliases": []string{"CVE-2021-23337"},
		"summary": "Command injection in lodash",
		"severity": []map[string]any{{
			"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
		}},
		"affected": []map[string]any{{
			"ranges": []map[string]any{{
				"events": []map[string]any{{"introduced": "0"}, {"fixed": "4.17.21"}},
			}},
		}},
		"references": []map[string]any{{"type": "WEB", "url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm"}},
	}
}

func asyncDetail() map[string]any {
	return map[string]any{
		"id":                "GHSA-xxxx-yyyy-zzzz",
		"database_specific": map[string]any{"severity": "MODERATE"},
	}
}

func TestQueryFetchesDetailsForIdentifiers(t *testing.T) {
	idsFor := func(name, version string) []string {
		switch name + "@" + version {
		case "lodash@4.17.20":
			return []string{"GHSA-35jh-r3h4-6jhm"}
		case "async@2.6.3":
			return []string{"GHSA-xxxx-yyyy-zzzz"}
		}
		return nil
	}
	fake := fakeOSV(t, idsFor, map[string]map[string]any{
		"GHSA-35jh-r3h4-6jhm": lodashDetail(),
		"GHSA-xxxx-yyyy-zzzz": asyncDetail(),
	}, false)
	client := New(fake.srv.URL, fake.srv.Client(), 2, nil)

	deps := []model.Dependency{
		dep(model.EcosystemNPM, "lodash", "4.17.20"),
		dep(model.EcosystemNPM, "async", "2.6.3"),
		dep(model.EcosystemNPM, "clean-pkg", "1.0.0"),
	}
	got, err := client.Query(context.Background(), deps)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if n := atomic.LoadInt64(&fake.batchCalls); n != 2 {
		t.Fatalf("expected 2 batch requests, got %d", n)
	}
	if n := atomic.LoadInt64(&fake.detailCalls); n != 2 {
		t.Fatalf("expected 2 detail requests, got %d", n)
	}
	lodash := got["pkg:npm/lodash@4.17.20"]
	if len(lodash) != 1 {
		t.Fatalf("lodash vulnerabilities: %+v", lodash)
	}
	v := lodash[0]
	if v.Severity != model.SeverityHigh {
		t.Errorf("CVSS 7.2 must map to high, got %q", v.Severity)
	}
	if v.CVSSScore == nil || *v.CVSSScore < 7.1 || *v.CVSSScore > 7.3 {
		t.Errorf("CVSS score: %v", v.CVSSScore)
	}
	if v.FixedVersion != "4.17.21" {
		t.Errorf("fixed version: %q", v.FixedVersion)
	}
	if len(v.Aliases) != 1 || v.Aliases[0] != "CVE-2021-23337" {
		t.Errorf("aliases: %+v", v.Aliases)
	}
	if len(v.References) != 1 {
		t.Errorf("references: %+v", v.References)
	}
	async := got["pkg:npm/async@2.6.3"]
	if len(async) != 1 || async[0].Severity != model.SeverityMedium {
		t.Fatalf("GHSA moderate fallback: %+v", async)
	}
	if entries, ok := got["pkg:npm/clean-pkg@1.0.0"]; !ok || len(entries) != 0 {
		t.Fatal("clean package must map to an empty result")
	}
}

func TestQueryUsesFullBatchDetailsWhenProvided(t *testing.T) {
	// Some deployments return full documents in the batch response.
	full := lodashDetail()
	mux := http.NewServeMux()
	var detailCalls int64
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var req osvBatchRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, 0, len(req.Queries))
		for _, q := range req.Queries {
			var vulns []map[string]any
			if q.Package.Name == "lodash" {
				vulns = []map[string]any{full}
			}
			results = append(results, map[string]any{"vulns": vulns})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	})
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&detailCalls, 1)
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := New(srv.URL, srv.Client(), 10, nil)
	got, err := client.Query(context.Background(), []model.Dependency{dep(model.EcosystemNPM, "lodash", "4.17.20")})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if n := atomic.LoadInt64(&detailCalls); n != 0 {
		t.Fatalf("full batch details must not trigger detail requests, got %d", n)
	}
	if len(got["pkg:npm/lodash@4.17.20"]) != 1 {
		t.Fatalf("findings: %+v", got)
	}
}

func TestQueryRetriesOnServerError(t *testing.T) {
	fake := fakeOSV(t, func(string, string) []string { return nil },
		map[string]map[string]any{}, true)
	client := New(fake.srv.URL, fake.srv.Client(), 10, nil)
	client.sleep = func(time.Duration) {}

	if _, err := client.Query(context.Background(), []model.Dependency{dep(model.EcosystemNPM, "a", "1.0.0")}); err != nil {
		t.Fatalf("Query after retry: %v", err)
	}
	if n := atomic.LoadInt64(&fake.batchCalls); n < 2 {
		t.Fatalf("expected a retry, got %d attempts", n)
	}
}

func TestQueryDedupesDetailFetches(t *testing.T) {
	// The same vulnerability can affect several packages: fetch it once.
	idsFor := func(string, string) []string { return []string{"GHSA-35jh-r3h4-6jhm"} }
	fake := fakeOSV(t, idsFor, map[string]map[string]any{"GHSA-35jh-r3h4-6jhm": lodashDetail()}, false)
	client := New(fake.srv.URL, fake.srv.Client(), 100, nil)
	deps := []model.Dependency{
		dep(model.EcosystemNPM, "lodash", "4.17.20"),
		dep(model.EcosystemNPM, "lodash-es", "4.17.20"),
	}
	if _, err := client.Query(context.Background(), deps); err != nil {
		t.Fatalf("Query: %v", err)
	}
	if n := atomic.LoadInt64(&fake.detailCalls); n != 1 {
		t.Fatalf("expected a single deduplicated detail request, got %d", n)
	}
}

func TestQueryRejectsResultCountMismatch(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := New(srv.URL, srv.Client(), 10, nil)
	_, err := client.Query(context.Background(), []model.Dependency{dep(model.EcosystemNPM, "lodash", "4.17.20")})
	if err == nil || !strings.Contains(err.Error(), "got 0 results for 1 queries") {
		t.Fatalf("mismatched result count must fail loudly: %v", err)
	}
}

func TestQueryRejectsEmptyVulnerabilityID(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{
			map[string]any{"vulns": []any{map[string]any{"modified": "2026-01-01T00:00:00Z"}}},
		}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := New(srv.URL, srv.Client(), 10, nil)
	_, err := client.Query(context.Background(), []model.Dependency{dep(model.EcosystemNPM, "lodash", "4.17.20")})
	if err == nil || !strings.Contains(err.Error(), "empty vulnerability id") {
		t.Fatalf("empty id must fail loudly: %v", err)
	}
}

func TestQuerySkipsWithdrawnAdvisories(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{
			map[string]any{"vulns": []any{
				map[string]any{"id": "GHSA-withdrawn", "withdrawn": "2026-01-01T00:00:00Z"},
				map[string]any{"id": "GHSA-live"},
			}},
		}})
	})
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": r.PathValue("id"), "database_specific": map[string]any{"severity": "LOW"},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := New(srv.URL, srv.Client(), 10, nil)
	got, err := client.Query(context.Background(), []model.Dependency{dep(model.EcosystemNPM, "lodash", "4.17.20")})
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	vulns := got["pkg:npm/lodash@4.17.20"]
	if len(vulns) != 1 || vulns[0].ID != "GHSA-live" {
		t.Fatalf("withdrawn advisory must be skipped: %+v", vulns)
	}
}

func TestQueryRejectsDetailIDMismatch(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{
			map[string]any{"vulns": []any{map[string]any{"id": "GHSA-requested"}}},
		}})
	})
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "GHSA-other"})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := New(srv.URL, srv.Client(), 10, nil)
	_, err := client.Query(context.Background(), []model.Dependency{dep(model.EcosystemNPM, "lodash", "4.17.20")})
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatched detail id must fail loudly: %v", err)
	}
}

func TestQuerySkipsNonQueryableDependencies(t *testing.T) {
	var batchCalls int64
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&batchCalls, 1)
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{}})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	deps := []model.Dependency{
		dep(model.EcosystemNPM, "local", "file:../local"),
		dep(model.EcosystemNPM, "workspace", "workspace:*"),
		dep(model.EcosystemNPM, "ranged", "^1.2.3"),
	}
	client := New(srv.URL, srv.Client(), 10, nil)
	got, err := client.Query(context.Background(), deps)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if n := atomic.LoadInt64(&batchCalls); n != 0 {
		t.Fatalf("non-registry versions must not be queried, got %d batch calls", n)
	}
	for _, dep := range deps {
		if entries, ok := got[dep.PURL]; !ok || len(entries) != 0 {
			t.Fatalf("unqueryable dependency must map to an empty result: %s %+v", dep.PURL, entries)
		}
	}
}

func TestQueryable(t *testing.T) {
	cases := []struct {
		dep  model.Dependency
		want bool
	}{
		{dep(model.EcosystemNPM, "lodash", "4.17.20"), true},
		{dep(model.EcosystemNPM, "lodash", "4.17.20-beta.1"), true},
		{dep(model.EcosystemNPM, "local", "file:../local"), false},
		{dep(model.EcosystemNPM, "workspace", "workspace:*"), false},
		{dep(model.EcosystemNPM, "ranged", "^1.2.3"), false},
		{dep(model.EcosystemGo, "github.com/go-chi/chi/v5", "v5.0.0"), true},
		{dep(model.EcosystemGo, "github.com/go-chi/chi/v5", "v5"), false},
	}
	for _, tc := range cases {
		if got := Queryable(tc.dep); got != tc.want {
			t.Errorf("%s@%s: got %v, want %v", tc.dep.Name, tc.dep.Version, got, tc.want)
		}
	}
}

func TestFileCacheServesSecondQuery(t *testing.T) {
	idsFor := func(name, _ string) []string {
		if name == "vulnerable" {
			return []string{"GHSA-1"}
		}
		return nil
	}
	fake := fakeOSV(t, idsFor, map[string]map[string]any{
		"GHSA-1": {"id": "GHSA-1", "database_specific": map[string]any{"severity": "LOW"}},
	}, false)
	cache := NewFileCache(t.TempDir(), time.Hour)
	client := New(fake.srv.URL, fake.srv.Client(), 100, cache)
	deps := []model.Dependency{
		dep(model.EcosystemNPM, "vulnerable", "1.0.0"),
		dep(model.EcosystemNPM, "clean", "2.0.0"),
	}

	first, err := client.Query(context.Background(), deps)
	if err != nil {
		t.Fatalf("first Query: %v", err)
	}
	batchAfterFirst := atomic.LoadInt64(&fake.batchCalls)
	detailAfterFirst := atomic.LoadInt64(&fake.detailCalls)

	second, err := client.Query(context.Background(), deps)
	if err != nil {
		t.Fatalf("second Query: %v", err)
	}
	if atomic.LoadInt64(&fake.batchCalls) != batchAfterFirst || atomic.LoadInt64(&fake.detailCalls) != detailAfterFirst {
		t.Fatal("second query must be served entirely from cache")
	}
	if len(first["pkg:npm/vulnerable@1.0.0"]) != len(second["pkg:npm/vulnerable@1.0.0"]) {
		t.Fatal("cached results differ")
	}
	if !strings.Contains(first["pkg:npm/vulnerable@1.0.0"][0].ID, "GHSA-1") {
		t.Fatal("unexpected cached vulnerability")
	}
}

func TestFileCacheExpiry(t *testing.T) {
	cache := NewFileCache(t.TempDir(), time.Hour)
	now := time.Now()
	cache.now = func() time.Time { return now }
	cache.Put("pkg:npm/x@1.0.0", []Vulnerability{{ID: "GHSA-1"}})
	if _, ok := cache.Get("pkg:npm/x@1.0.0"); !ok {
		t.Fatal("fresh entry must hit")
	}
	now = now.Add(2 * time.Hour)
	if _, ok := cache.Get("pkg:npm/x@1.0.0"); ok {
		t.Fatal("expired entry must miss")
	}
}

func TestFileCacheOverwriteAndCorruption(t *testing.T) {
	cache := NewFileCache(t.TempDir(), time.Hour)
	cache.Put("pkg:npm/x@1.0.0", []Vulnerability{{ID: "GHSA-1"}})
	cache.Put("pkg:npm/x@1.0.0", []Vulnerability{{ID: "GHSA-2"}})
	vulns, ok := cache.Get("pkg:npm/x@1.0.0")
	if !ok || len(vulns) != 1 || vulns[0].ID != "GHSA-2" {
		t.Fatalf("overwritten entry = %+v, ok=%v", vulns, ok)
	}
	// A partial or corrupt entry is a miss, never a wrong vulnerability.
	if err := os.WriteFile(cache.path("pkg:npm/x@1.0.0"), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := cache.Get("pkg:npm/x@1.0.0"); ok {
		t.Fatal("corrupt entry must miss")
	}
}
