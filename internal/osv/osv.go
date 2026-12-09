// Package osv queries the OSV vulnerability database and normalizes results.
//
// The OSV batch endpoint only returns vulnerability identifiers, so the client
// performs a two-step lookup: querybatch for the affected packages, then the
// per-vulnerability detail endpoint for IDs not already cached. Only package
// coordinates are sent over the network — never source code.
package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rastor-sec/engine/internal/cvss"
	"github.com/rastor-sec/engine/internal/model"
)

// detailCacheKey prefixes detail entries in the shared cache.
const detailCacheKey = "vuln:"

// detailConcurrency bounds concurrent detail requests.
const detailConcurrency = 8

// Vulnerability is a normalized OSV entry.
type Vulnerability struct {
	ID           string
	Aliases      []string
	Summary      string
	Details      string
	Severity     model.Severity
	CVSSScore    *float64
	CVSSVector   string
	FixedVersion string
	References   []string
	// Affected keeps the per-package affected ranges so callers can pick the
	// fix that belongs to the installed release line. FixedVersion alone is
	// ambiguous when an advisory covers several major versions (for example
	// immutable 4.x and 5.x): the first "fixed" event is not necessarily a
	// valid upgrade for the version in use.
	Affected []Affected
	// Withdrawn is the timestamp of a withdrawn advisory. Withdrawn entries
	// are not reported: they no longer describe a vulnerability.
	Withdrawn string
}

// Affected describes the package and ranges an advisory applies to.
type Affected struct {
	Package  AffectedPackage
	Ranges   []AffectedRange
	Versions []string
}

// AffectedPackage identifies the package an affected entry belongs to.
type AffectedPackage struct {
	Ecosystem string
	Name      string
	PURL      string
}

// AffectedRange is one introduced/fixed interval of an advisory.
type AffectedRange struct {
	Type       string
	Introduced string
	Fixed      string
}

// Client is an OSV API client.
type Client struct {
	BaseURL   string
	HTTP      *http.Client
	BatchSize int
	Cache     Cache
	// sleep is injectable for tests.
	sleep func(time.Duration)
}

// New creates an OSV client. baseURL defaults to the public API when empty.
func New(baseURL string, httpClient *http.Client, batchSize int, cache Cache) *Client {
	if baseURL == "" {
		baseURL = "https://api.osv.dev"
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}
	if batchSize <= 0 {
		batchSize = 500
	}
	return &Client{
		BaseURL:   strings.TrimRight(baseURL, "/"),
		HTTP:      httpClient,
		BatchSize: batchSize,
		Cache:     cache,
		sleep:     time.Sleep,
	}
}

type osvQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version string `json:"version"`
}

type osvBatchRequest struct {
	Queries []osvQuery `json:"queries"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// osvVulnerability covers both the minimal batch form ({id, modified}) and the
// full detail form returned by /v1/vulns/{id}.
type osvVulnerability struct {
	ID               string          `json:"id"`
	Aliases          []string        `json:"aliases"`
	Summary          string          `json:"summary"`
	Details          string          `json:"details"`
	Withdrawn        string          `json:"withdrawn"`
	Severity         []osvSeverity   `json:"severity"`
	DatabaseSpecific json.RawMessage `json:"database_specific"`
	Affected         []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
			PURL      string `json:"purl"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced string `json:"introduced"`
				Fixed      string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
		Versions []string `json:"versions"`
	} `json:"affected"`
	References []osvReference `json:"references"`
}

// isDetail reports whether a batch entry already carries full details.
func (v osvVulnerability) isDetail() bool {
	return v.Summary != "" || len(v.Severity) > 0 || len(v.DatabaseSpecific) > 0
}

type osvBatchResponse struct {
	Results []struct {
		Vulns []osvVulnerability `json:"vulns"`
	} `json:"results"`
}

// Query returns the vulnerabilities per package URL.
//
// The returned map always contains an entry per requested package (possibly
// empty), which lets callers distinguish "no vulnerabilities" from "not
// queried".
func (c *Client) Query(ctx context.Context, deps []model.Dependency) (map[string][]Vulnerability, error) {
	out := make(map[string][]Vulnerability, len(deps))
	var pending []model.Dependency
	for _, dep := range deps {
		if !Queryable(dep) {
			// Local paths, workspace protocols and git references have no
			// registry version to query. Recording an empty result is honest
			// only because the caller also records the skipped dependency in
			// coverage.
			out[dep.PURL] = nil
			continue
		}
		if c.Cache != nil {
			if cached, ok := c.Cache.Get(dep.PURL); ok {
				out[dep.PURL] = cached
				continue
			}
		}
		pending = append(pending, dep)
	}
	if len(pending) == 0 {
		return out, nil
	}

	// Phase 1: identify affected package URLs (some deployments also return
	// full details in the batch response).
	idsByPURL := make(map[string][]string, len(pending))
	details := make(map[string]Vulnerability)
	for start := 0; start < len(pending); start += c.BatchSize {
		end := start + c.BatchSize
		if end > len(pending) {
			end = len(pending)
		}
		batch := pending[start:end]
		if err := c.queryBatch(ctx, batch, idsByPURL, details); err != nil {
			return nil, err
		}
	}

	// Phase 2: fetch details for identifiers not already resolved.
	if err := c.resolveDetails(ctx, idsByPURL, details); err != nil {
		return nil, err
	}

	// Compose deterministic per-package results and cache them.
	for _, dep := range pending {
		ids := idsByPURL[dep.PURL]
		vulns := make([]Vulnerability, 0, len(ids))
		for _, id := range ids {
			if v, ok := details[id]; ok && v.Withdrawn == "" {
				vulns = append(vulns, v)
			}
		}
		sort.Slice(vulns, func(i, j int) bool { return vulns[i].ID < vulns[j].ID })
		out[dep.PURL] = vulns
		if c.Cache != nil {
			c.Cache.Put(dep.PURL, vulns)
		}
	}
	return out, nil
}

// queryBatch queries one batch and records the vulnerability IDs per package
// URL. Full detail documents returned in the batch (non-standard but supported)
// are stored in details.
func (c *Client) queryBatch(ctx context.Context, deps []model.Dependency, idsByPURL map[string][]string, details map[string]Vulnerability) error {
	request := osvBatchRequest{Queries: make([]osvQuery, len(deps))}
	for i, dep := range deps {
		request.Queries[i].Package.Name = dep.Name
		request.Queries[i].Package.Ecosystem = string(dep.Ecosystem)
		request.Queries[i].Version = dep.Version
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return err
	}
	var resp osvBatchResponse
	if err := c.postWithRetry(ctx, "/v1/querybatch", payload, &resp); err != nil {
		return fmt.Errorf("osv querybatch: %w", err)
	}
	if len(resp.Results) != len(deps) {
		return fmt.Errorf("osv querybatch: got %d results for %d queries", len(resp.Results), len(deps))
	}
	for i, result := range resp.Results {
		purl := deps[i].PURL
		seen := make(map[string]bool, len(result.Vulns))
		for _, raw := range result.Vulns {
			if raw.ID == "" {
				return fmt.Errorf("osv querybatch: empty vulnerability id for %s", deps[i].PURL)
			}
			if raw.Withdrawn != "" || seen[raw.ID] {
				continue
			}
			seen[raw.ID] = true
			idsByPURL[purl] = append(idsByPURL[purl], raw.ID)
			// Some deployments return full details in the batch response: use
			// them directly instead of issuing another request.
			if raw.isDetail() {
				v := normalizeVulnerability(raw)
				details[raw.ID] = v
				if c.Cache != nil {
					c.Cache.Put(detailCacheKey+raw.ID, []Vulnerability{v})
				}
			}
		}
	}
	return nil
}

// resolveDetails fills details for every vulnerability ID, preferring the
// already-known set and the cache, fetching the rest concurrently.
func (c *Client) resolveDetails(ctx context.Context, idsByPURL map[string][]string, details map[string]Vulnerability) error {
	unique := make(map[string]bool)
	for _, ids := range idsByPURL {
		for _, id := range ids {
			unique[id] = true
		}
	}
	var missing []string
	for id := range unique {
		if _, ok := details[id]; ok {
			continue
		}
		if c.Cache != nil {
			if cached, ok := c.Cache.Get(detailCacheKey + id); ok {
				if len(cached) == 1 && cached[0].ID == id {
					details[id] = cached[0]
					continue
				}
			}
		}
		missing = append(missing, id)
	}
	if len(missing) == 0 {
		return nil
	}

	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		errs []error
		sem  = make(chan struct{}, detailConcurrency)
	)
	for _, id := range missing {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			v, err := c.fetchDetail(ctx, id)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			details[id] = v
		}(id)
	}
	wg.Wait()
	if len(errs) > 0 {
		return fmt.Errorf("osv details: %w", errs[0])
	}
	return nil
}

// fetchDetail fetches and normalizes a full vulnerability document.
func (c *Client) fetchDetail(ctx context.Context, id string) (Vulnerability, error) {
	var raw osvVulnerability
	url := c.BaseURL + "/v1/vulns/" + id
	if err := c.getWithRetry(ctx, url, &raw); err != nil {
		return Vulnerability{}, fmt.Errorf("fetch %s: %w", id, err)
	}
	if raw.ID == "" || raw.ID != id {
		return Vulnerability{}, fmt.Errorf("fetch %s: response id %q does not match the requested advisory", id, raw.ID)
	}
	v := normalizeVulnerability(raw)
	if c.Cache != nil {
		c.Cache.Put(detailCacheKey+id, []Vulnerability{v})
	}
	return v, nil
}

// postWithRetry performs a POST with retries on 429 and 5xx responses.
func (c *Client) postWithRetry(ctx context.Context, path string, payload []byte, out any) error {
	return c.withRetry(ctx, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "rastor")
		return req, nil
	}, out)
}

// getWithRetry performs a GET with retries on 429 and 5xx responses.
func (c *Client) getWithRetry(ctx context.Context, url string, out any) error {
	return c.withRetry(ctx, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "rastor")
		return req, nil
	}, out)
}

func (c *Client) withRetry(ctx context.Context, build func() (*http.Request, error), out any) error {
	backoff := 100 * time.Millisecond
	for attempt := 0; attempt < 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		req, err := build()
		if err != nil {
			return err
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return err
		}
		if resp.StatusCode == http.StatusOK {
			decodeErr := json.NewDecoder(resp.Body).Decode(out)
			resp.Body.Close()
			if decodeErr != nil {
				return fmt.Errorf("invalid response: %w", decodeErr)
			}
			return nil
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		resp.Body.Close()
		if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
			return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(body)))
		}
		c.sleep(backoff)
		if err := ctx.Err(); err != nil {
			return err
		}
		backoff *= 4
	}
	return fmt.Errorf("retries exhausted")
}

// normalizeVulnerability maps the wire format to the internal model.
func normalizeVulnerability(raw osvVulnerability) Vulnerability {
	v := Vulnerability{
		ID:        raw.ID,
		Aliases:   raw.Aliases,
		Summary:   raw.Summary,
		Details:   raw.Details,
		Withdrawn: raw.Withdrawn,
	}
	// Prefer a real CVSS v3 vector; the qualitative label is a fallback.
	for _, sev := range raw.Severity {
		if strings.HasPrefix(sev.Type, "CVSS_V3") || strings.HasPrefix(sev.Type, "CVSS_V4") {
			if vector, err := cvss.Parse(sev.Score); err == nil {
				score := vector.BaseScore()
				v.CVSSScore = &score
				v.CVSSVector = sev.Score
				v.Severity = model.SeverityFromCVSS(score)
				break
			}
		}
	}
	if v.Severity == "" {
		var specific struct {
			Severity string `json:"severity"`
		}
		_ = json.Unmarshal(raw.DatabaseSpecific, &specific)
		if sev, err := model.ParseSeverity(specific.Severity); err == nil {
			v.Severity = sev
		}
	}
	if v.Severity == "" {
		v.Severity = model.SeverityInfo
	}
	v.FixedVersion = fixedVersion(raw)
	v.Affected = normalizeAffected(raw)
	for _, ref := range raw.References {
		if ref.URL != "" && len(v.References) < 5 {
			v.References = append(v.References, ref.URL)
		}
	}
	return v
}

// Queryable reports whether a dependency carries a concrete registry version
// that OSV can answer for. Local paths, workspace protocols, git references and
// ranges are not queryable; callers must record them as coverage limitations
// instead of treating their empty result as "no vulnerabilities".
func Queryable(dep model.Dependency) bool {
	v := strings.TrimSpace(dep.Version)
	if v == "" {
		return false
	}
	lower := strings.ToLower(v)
	for _, prefix := range []string{
		"file:", "link:", "workspace:", "portal:", "patch:", "catalog:",
		"git+", "git:", "github:", "http:", "https:", "npm:",
	} {
		if strings.HasPrefix(lower, prefix) {
			return false
		}
	}
	if strings.ContainsAny(v, " \t<>^~*|=,") {
		return false
	}
	switch dep.Ecosystem {
	case model.EcosystemGo:
		// Go module versions are vMAJOR.MINOR.PATCH or pseudo-versions with
		// the same three numeric components.
		return len(v) > 1 && v[0] == 'v' && v[1] >= '0' && v[1] <= '9' && strings.Count(v, ".") >= 2
	default:
		return v[0] >= '0' && v[0] <= '9'
	}
}

func fixedVersion(raw osvVulnerability) string {
	for _, affected := range raw.Affected {
		for _, rng := range affected.Ranges {
			for _, event := range rng.Events {
				if event.Fixed != "" {
					return event.Fixed
				}
			}
		}
	}
	return ""
}
