package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rastor-sec/engine/internal/config"
	"github.com/rastor-sec/engine/internal/engine"
	"github.com/rastor-sec/engine/internal/model"
	"github.com/rastor-sec/engine/internal/store"
)

const testToken = "test-token"

// fakeOSV answers the two-step OSV protocol for lodash 4.17.20.
func fakeOSV(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Queries []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
				Version string `json:"version"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		results := make([]map[string]any, 0, len(req.Queries))
		for _, q := range req.Queries {
			var vulns []map[string]any
			if q.Package.Name == "lodash" && q.Version == "4.17.20" {
				vulns = []map[string]any{{"id": "GHSA-test", "modified": "2026-01-01T00:00:00Z"}}
			}
			results = append(results, map[string]any{"vulns": vulns})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	})
	mux.HandleFunc("GET /v1/vulns/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "GHSA-test",
			"aliases": []string{"CVE-2021-0001"},
			"summary": "Test vulnerability in lodash",
			"severity": []map[string]any{{
				"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
			}},
			"affected": []map[string]any{{"ranges": []map[string]any{{
				"events": []map[string]any{{"introduced": "0"}, {"fixed": "4.17.21"}},
			}}}},
		})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func newTestServer(t *testing.T) (*store.Store, *httptest.Server) {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, url)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(st.Close)
	// Tests use unique targets; do not truncate shared tables, because the API
	// and store packages run in parallel against the same database.

	cfg := config.Default()
	cfg.OSVAPIBaseURL = fakeOSV(t).URL
	cfg.SecretsEnabled = false
	eng := engine.NewWithCache(cfg, nil)
	srv := httptest.NewServer(New(st, eng, "test", Options{
		Token:     testToken,
		ScanRoot:  os.TempDir(),
		RateLimit: 0,
	}))
	t.Cleanup(srv.Close)
	return st, srv
}

// repoFixture writes a minimal npm project with a vulnerable lodash.
func repoFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("package.json", `{"dependencies": {"lodash": "^4.17.0"}}`)
	write("package-lock.json", `{"lockfileVersion": 3, "packages": {
		"node_modules/lodash": {"version": "4.17.20"}
	}}`)
	return root
}

func doJSON(t *testing.T, method, url string, body any, token string) (*http.Response, []byte) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequest(method, url, &buf)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, data
}

func TestAPIRequiresToken(t *testing.T) {
	_, srv := newTestServer(t)
	resp, _ := doJSON(t, http.MethodGet, srv.URL+"/v1/scans", nil, "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token must be rejected: %d", resp.StatusCode)
	}
	resp, data := doJSON(t, http.MethodGet, srv.URL+"/healthz", nil, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health must not require a token: %d", resp.StatusCode)
	}
	var health struct {
		Status              string `json:"status"`
		EngineVersion       string `json:"engine_version"`
		ReportSchemaVersion int    `json:"report_schema_version"`
	}
	if err := json.Unmarshal(data, &health); err != nil {
		t.Fatalf("health payload: %v", err)
	}
	if health.Status != "ok" || health.EngineVersion != "test" ||
		health.ReportSchemaVersion != engine.ReportSchemaVersion {
		t.Fatalf("health payload = %+v", health)
	}
}

func TestAPISecureByDefaultWithoutToken(t *testing.T) {
	handler := New(nil, nil, "test", Options{ScanRoot: t.TempDir()})
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	resp, _ := doJSON(t, http.MethodGet, srv.URL+"/v1/scans", nil, "")
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("an unconfigured token must fail closed: %d", resp.StatusCode)
	}
}

func TestResolveScanPathRejectsEscape(t *testing.T) {
	root := t.TempDir()
	inside := filepath.Join(root, "repo")
	if err := os.Mkdir(inside, 0o755); err != nil {
		t.Fatal(err)
	}
	s := &Server{scanRoot: root}
	if _, err := s.resolveScanPath(inside); err != nil {
		t.Fatalf("inside path rejected: %v", err)
	}
	if _, err := s.resolveScanPath(filepath.Join(root, "..", "..")); err == nil {
		t.Fatal("path outside the scan root must be rejected")
	}
}

func TestRateLimiter(t *testing.T) {
	limiter := newRateLimiter(2)
	now := time.Now()
	if !limiter.allow("1.2.3.4", now) || !limiter.allow("1.2.3.4", now) {
		t.Fatal("the first two requests must pass")
	}
	if limiter.allow("1.2.3.4", now) {
		t.Fatal("the third request in the window must be limited")
	}
	if !limiter.allow("5.6.7.8", now) {
		t.Fatal("another IP must have its own budget")
	}
	if !limiter.allow("1.2.3.4", now.Add(time.Minute)) {
		t.Fatal("the window must reset")
	}
}

func TestAPIEndToEnd(t *testing.T) {
	_, srv := newTestServer(t)
	root := repoFixture(t)

	// Scan and persist.
	resp, data := doJSON(t, http.MethodPost, srv.URL+"/v1/scans", map[string]string{"path": root}, testToken)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create scan: %d %s", resp.StatusCode, data)
	}
	var created struct {
		ScanID        string         `json:"scan_id"`
		SchemaVersion int            `json:"schema_version"`
		EngineVersion string         `json:"engine_version"`
		Complete      bool           `json:"complete"`
		Coverage      model.Coverage `json:"coverage"`
		Stats         struct {
			Findings int `json:"findings"`
		} `json:"stats"`
	}
	if err := json.Unmarshal(data, &created); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if created.ScanID == "" || created.Stats.Findings != 1 {
		t.Fatalf("created: %s", data)
	}
	if created.SchemaVersion != engine.ReportSchemaVersion || created.EngineVersion != "test" {
		t.Fatalf("scan response must carry the report contract: %s", data)
	}
	if created.Complete != created.Coverage.Complete {
		t.Fatalf("complete must mirror coverage.complete: %s", data)
	}
	if !created.Coverage.InventoryComplete || created.Coverage.ManifestsParsed != 2 {
		t.Fatalf("scan response must explain coverage: %s", data)
	}
	// The fixture has no JS/TS sources, so reachability is incomplete and the
	// scan must not be presented as a complete result.
	if created.Coverage.ReachabilityComplete || created.Complete {
		t.Fatalf("analysis-incomplete scan must not be reported as complete: %s", data)
	}

	// List and fetch the scan.
	resp, data = doJSON(t, http.MethodGet, srv.URL+"/v1/scans?target="+url.QueryEscape(root), nil, testToken)
	if resp.StatusCode != http.StatusOK || !bytes.Contains(data, []byte(created.ScanID)) {
		t.Fatalf("list scans: %d %s", resp.StatusCode, data)
	}
	resp, data = doJSON(t, http.MethodGet, srv.URL+"/v1/scans/"+created.ScanID, nil, testToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get scan: %d %s", resp.StatusCode, data)
	}
	var fetched struct {
		ID            string         `json:"id"`
		Target        string         `json:"target"`
		SchemaVersion int            `json:"schema_version"`
		EngineVersion string         `json:"engine_version"`
		Coverage      model.Coverage `json:"coverage"`
		ReachState    map[string]int `json:"reachability_states"`
	}
	if err := json.Unmarshal(data, &fetched); err != nil || fetched.Target != root {
		t.Fatalf("get scan payload: %v %s", err, data)
	}
	if fetched.SchemaVersion != engine.ReportSchemaVersion || fetched.EngineVersion != "test" {
		t.Fatalf("persisted versions must roundtrip: %s", data)
	}
	if !fetched.Coverage.InventoryComplete {
		t.Fatalf("persisted coverage must roundtrip: %s", data)
	}
	if len(fetched.ReachState) == 0 {
		t.Fatalf("persisted reachability states must roundtrip: %s", data)
	}

	// Findings and dependencies.
	resp, data = doJSON(t, http.MethodGet, srv.URL+"/v1/scans/"+created.ScanID+"/findings", nil, testToken)
	if resp.StatusCode != http.StatusOK || !bytes.Contains(data, []byte("CVE-2021-0001")) {
		t.Fatalf("scan findings: %d %s", resp.StatusCode, data)
	}
	for _, field := range []string{"priority_explanation", "reachability_state", "dependency_scope"} {
		if !bytes.Contains(data, []byte(`"`+field+`"`)) {
			t.Fatalf("stored finding must keep %s: %s", field, data)
		}
	}
	resp, data = doJSON(t, http.MethodGet, srv.URL+"/v1/scans/"+created.ScanID+"/dependencies", nil, testToken)
	if resp.StatusCode != http.StatusOK || !bytes.Contains(data, []byte("lodash")) {
		t.Fatalf("scan dependencies: %d %s", resp.StatusCode, data)
	}

	// SBOM and SARIF.
	resp, data = doJSON(t, http.MethodGet, srv.URL+"/v1/scans/"+created.ScanID+"/sbom", nil, testToken)
	if resp.StatusCode != http.StatusOK || !bytes.Contains(data, []byte("CycloneDX")) {
		t.Fatalf("sbom: %d %s", resp.StatusCode, data)
	}
	resp, data = doJSON(t, http.MethodGet, srv.URL+"/v1/scans/"+created.ScanID+"/sarif", nil, testToken)
	if resp.StatusCode != http.StatusOK || !bytes.Contains(data, []byte("2.1.0")) {
		t.Fatalf("sarif: %d %s", resp.StatusCode, data)
	}

	// Second scan after "fixing" lodash: diff should report the resolution.
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"),
		[]byte(`{"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.21"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	resp, data = doJSON(t, http.MethodPost, srv.URL+"/v1/scans", map[string]string{"path": root}, testToken)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("second scan: %d %s", resp.StatusCode, data)
	}
	var second struct {
		ScanID string `json:"scan_id"`
	}
	_ = json.Unmarshal(data, &second)

	resp, data = doJSON(t, http.MethodGet,
		srv.URL+"/v1/scans/"+second.ScanID+"/diff?against="+created.ScanID, nil, testToken)
	if resp.StatusCode != http.StatusOK || !bytes.Contains(data, []byte(`"resolved":[`)) {
		t.Fatalf("diff: %d %s", resp.StatusCode, data)
	}

	// Stored findings by target.
	resp, data = doJSON(t, http.MethodGet, srv.URL+"/v1/findings?target="+url.QueryEscape(root), nil, testToken)
	if resp.StatusCode != http.StatusOK || !bytes.Contains(data, []byte("CVE-2021-0001")) {
		t.Fatalf("findings: %d %s", resp.StatusCode, data)
	}

	// Validation errors.
	resp, _ = doJSON(t, http.MethodPost, srv.URL+"/v1/scans", map[string]string{"path": "does-not-exist"}, testToken)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid path must be 400: %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, http.MethodGet, srv.URL+"/v1/findings", nil, testToken)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("missing target must be 400: %d", resp.StatusCode)
	}
}
