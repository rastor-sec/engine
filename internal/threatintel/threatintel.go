// Package threatintel enriches findings with public exploit intelligence:
// the FIRST EPSS exploit prediction score and the CISA KEV catalog of actively
// exploited vulnerabilities.
//
// Enrichment is best-effort: a failing feed produces a warning, never a failed
// scan, because availability data must not block a security review.
package threatintel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/appsecuy/engine/internal/model"
)

// epssChunkSize bounds CVE identifiers per EPSS request.
const epssChunkSize = 50

// Enricher annotates findings with EPSS scores and KEV flags.
type Enricher struct {
	EPSSBaseURL string
	KEVURL      string
	CacheDir    string
	TTL         time.Duration
	HTTP        *http.Client
	// now and sleep are injectable for tests.
	now   func() time.Time
	sleep func(time.Duration)
}

// New creates an enricher. A non-positive TTL disables cache expiry.
func New(epssBaseURL, kevURL, cacheDir string, ttl time.Duration) *Enricher {
	return &Enricher{
		EPSSBaseURL: strings.TrimRight(epssBaseURL, "/"),
		KEVURL:      kevURL,
		CacheDir:    cacheDir,
		TTL:         ttl,
		HTTP:        &http.Client{Timeout: 60 * time.Second},
		now:         time.Now,
		sleep:       time.Sleep,
	}
}

// Enrich annotates findings in place and adjusts their priority.
//
// KEV findings are escalated to at least 95; findings with an EPSS score above
// 0.5 are escalated by 15%. Both signals are independent of reachability.
func (e *Enricher) Enrich(ctx context.Context, findings []model.Finding) []string {
	var warnings []string
	cves := collectCVEs(findings)
	if len(cves) == 0 {
		return nil
	}

	kev, kevErr := e.loadKEV(ctx)
	if kevErr != nil {
		warnings = append(warnings, fmt.Sprintf("KEV feed unavailable: %v", kevErr))
	}
	scores, epssErr := e.loadEPSS(ctx, cves)
	if epssErr != nil {
		warnings = append(warnings, fmt.Sprintf("EPSS API unavailable: %v", epssErr))
	}

	for i := range findings {
		for _, ref := range findings[i].ExternalRefs {
			if !strings.HasPrefix(ref, "CVE-") {
				continue
			}
			if score, ok := scores[ref]; ok {
				findings[i].EPSS = &score
			}
			if kev[ref] {
				findings[i].KEV = true
			}
		}
		adjustPriority(&findings[i])
	}
	return warnings
}

// adjustPriority applies the exploit-intelligence modifiers.
func adjustPriority(f *model.Finding) {
	if f.KEV && f.Priority < 95 {
		f.Priority = 95
	}
	if f.EPSS != nil && *f.EPSS >= 0.5 {
		f.Priority = f.Priority * 115 / 100
		if f.Priority > 100 {
			f.Priority = 100
		}
	}
}

// collectCVEs returns the unique CVE identifiers referenced by the findings.
func collectCVEs(findings []model.Finding) []string {
	seen := map[string]bool{}
	var cves []string
	for _, f := range findings {
		for _, ref := range f.ExternalRefs {
			if strings.HasPrefix(ref, "CVE-") && !seen[ref] {
				seen[ref] = true
				cves = append(cves, ref)
			}
		}
	}
	sort.Strings(cves)
	return cves
}

type kevFeed struct {
	Vulnerabilities []struct {
		CVEID string `json:"cveID"`
	} `json:"vulnerabilities"`
}

// loadKEV returns the KEV set, using the on-disk cache when fresh.
func (e *Enricher) loadKEV(ctx context.Context) (map[string]bool, error) {
	cachePath := filepath.Join(e.CacheDir, "kev.json")
	var cached struct {
		FetchedAt time.Time `json:"fetched_at"`
		CVEs      []string  `json:"cves"`
	}
	if readJSON(cachePath, &cached) && e.freshCache(cached.FetchedAt) {
		out := make(map[string]bool, len(cached.CVEs))
		for _, c := range cached.CVEs {
			out[c] = true
		}
		return out, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, e.KEVURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "appsec-engine")
	resp, err := e.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	var feed kevFeed
	if err := json.NewDecoder(resp.Body).Decode(&feed); err != nil {
		return nil, fmt.Errorf("invalid feed: %w", err)
	}
	out := make(map[string]bool, len(feed.Vulnerabilities))
	cves := make([]string, 0, len(feed.Vulnerabilities))
	for _, v := range feed.Vulnerabilities {
		if v.CVEID != "" {
			out[v.CVEID] = true
			cves = append(cves, v.CVEID)
		}
	}
	writeJSON(cachePath, map[string]any{"fetched_at": e.now().UTC(), "cves": cves})
	return out, nil
}

type epssResponse struct {
	Data []struct {
		CVE  string `json:"cve"`
		EPSS string `json:"epss"`
	} `json:"data"`
}

// loadEPSS fetches scores for the given CVEs, using the cache for known entries.
func (e *Enricher) loadEPSS(ctx context.Context, cves []string) (map[string]float64, error) {
	scores := make(map[string]float64, len(cves))
	var missing []string
	for _, cve := range cves {
		var cached struct {
			FetchedAt time.Time `json:"fetched_at"`
			EPSS      *float64  `json:"epss"`
		}
		if readJSON(filepath.Join(e.CacheDir, "epss_"+cve+".json"), &cached) && e.freshCache(cached.FetchedAt) {
			if cached.EPSS != nil {
				scores[cve] = *cached.EPSS
			}
			continue
		}
		missing = append(missing, cve)
	}

	for start := 0; start < len(missing); start += epssChunkSize {
		end := start + epssChunkSize
		if end > len(missing) {
			end = len(missing)
		}
		chunk := missing[start:end]
		url := e.EPSSBaseURL + "/epss?cve=" + strings.Join(chunk, ",")
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "appsec-engine")
		resp, err := e.HTTP.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			return nil, fmt.Errorf("EPSS API: %s", resp.Status)
		}
		var body epssResponse
		decodeErr := json.NewDecoder(resp.Body).Decode(&body)
		resp.Body.Close()
		if decodeErr != nil {
			return nil, fmt.Errorf("invalid EPSS response: %w", decodeErr)
		}
		found := map[string]float64{}
		for _, row := range body.Data {
			if row.CVE == "" || row.EPSS == "" {
				continue
			}
			value, err := strconv.ParseFloat(row.EPSS, 64)
			if err != nil {
				continue
			}
			found[row.CVE] = value
			scores[row.CVE] = value
		}
		for _, cve := range chunk {
			var ptr *float64
			if value, ok := found[cve]; ok {
				ptr = &value
			}
			writeJSON(filepath.Join(e.CacheDir, "epss_"+cve+".json"),
				map[string]any{"fetched_at": e.now().UTC(), "epss": ptr})
		}
		if end < len(missing) {
			e.sleep(200 * time.Millisecond)
		}
	}
	return scores, nil
}

// freshCache reports whether a cache entry is within its TTL.
func (e *Enricher) freshCache(fetchedAt time.Time) bool {
	if fetchedAt.IsZero() {
		return false
	}
	return e.TTL <= 0 || e.now().Sub(fetchedAt) <= e.TTL
}

func readJSON(path string, value any) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return json.Unmarshal(data, value) == nil
}

func writeJSON(path string, value any) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return
	}
	data, err := json.Marshal(value)
	if err != nil {
		return
	}
	_ = os.WriteFile(path, data, 0o644)
}
