// Package api exposes the engine over HTTP.
//
// The API is intentionally small: it runs scans synchronously and serves the
// persisted results (findings, inventories, SBOMs, SARIF and diffs). It is
// meant to run behind the SaaS control plane or as a local service.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/rastor-sec/engine/internal/engine"
	"github.com/rastor-sec/engine/internal/model"
	"github.com/rastor-sec/engine/internal/report"
	"github.com/rastor-sec/engine/internal/store"
)

// scanTimeout bounds an API-triggered scan.
const scanTimeout = 15 * time.Minute

// Options configures the API's security boundaries.
type Options struct {
	// Token is required on every /v1 route. When empty, Insecure must be true
	// for the server to start.
	Token string
	// Insecure allows an empty token. Local development only.
	Insecure bool
	// ScanRoot is the directory tree the API may scan.
	ScanRoot string
	// RateLimit is the maximum requests per minute per client IP; zero
	// disables the limiter.
	RateLimit int
}

// Server wires the store and the engine behind an http.Handler.
type Server struct {
	store    *store.Store
	engine   *engine.Engine
	version  string
	token    string
	insecure bool
	scanRoot string
	limiter  *rateLimiter
}

// New builds the HTTP handler. Every /v1 route requires the bearer token unless
// Options.Insecure is set, and every scan path must resolve inside ScanRoot.
func New(st *store.Store, eng *engine.Engine, engineVersion string, opts Options) http.Handler {
	root := opts.ScanRoot
	if root == "" {
		root = "."
	}
	if abs, err := filepath.Abs(root); err == nil {
		root = abs
	}
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	s := &Server{
		store:    st,
		engine:   eng,
		version:  engineVersion,
		token:    opts.Token,
		insecure: opts.Insecure,
		scanRoot: filepath.Clean(root),
		limiter:  newRateLimiter(opts.RateLimit),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("POST /v1/scans", s.createScan)
	mux.HandleFunc("GET /v1/scans", s.listScans)
	mux.HandleFunc("GET /v1/scans/{scanID}", s.getScan)
	mux.HandleFunc("GET /v1/scans/{scanID}/findings", s.scanFindings)
	mux.HandleFunc("GET /v1/scans/{scanID}/dependencies", s.scanDependencies)
	mux.HandleFunc("GET /v1/scans/{scanID}/sbom", s.scanSBOM)
	mux.HandleFunc("GET /v1/scans/{scanID}/sarif", s.scanSARIF)
	mux.HandleFunc("GET /v1/scans/{scanID}/diff", s.scanDiff)
	mux.HandleFunc("GET /v1/findings", s.listFindings)
	return s.securityHeaders(s.rateLimit(s.requireAuth(mux)))
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	if s.token == "" {
		if s.insecure {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/healthz" {
				next.ServeHTTP(w, r)
				return
			}
			writeError(w, http.StatusServiceUnavailable, "api_token_required",
				"set RASTOR_API_TOKEN, or RASTOR_API_INSECURE=true for local-only use")
		})
	}
	expected := []byte("Bearer " + s.token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		provided := []byte(r.Header.Get("Authorization"))
		if subtle.ConstantTimeCompare(provided, expected) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid or missing API token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) rateLimit(next http.Handler) http.Handler {
	if s.limiter == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		if !s.limiter.allow(clientIP(r), time.Now()) {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// rateLimiter is a fixed-window, per-IP request counter.
type rateLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Time
	hits   map[string]int
}

func newRateLimiter(limit int) *rateLimiter {
	if limit <= 0 {
		return nil
	}
	return &rateLimiter{limit: limit, hits: make(map[string]int)}
}

func (l *rateLimiter) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	window := now.Truncate(time.Minute)
	if !window.Equal(l.window) {
		l.window = window
		l.hits = make(map[string]int)
	}
	if l.hits[ip] >= l.limit {
		return false
	}
	l.hits[ip]++
	return true
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":                "ok",
		"engine_version":        s.version,
		"report_schema_version": engine.ReportSchemaVersion,
	})
}

type createScanRequest struct {
	Path     string   `json:"path"`
	Excludes []string `json:"excludes"`
}

// createScan runs a scan synchronously, persists it and returns its summary.
func (s *Server) createScan(w http.ResponseWriter, r *http.Request) {
	var req createScanRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid JSON body")
		return
	}
	if req.Path == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "path is required")
		return
	}
	scanPath, err := s.resolveScanPath(req.Path)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_path", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), scanTimeout)
	defer cancel()

	result, err := s.engine.ScanWithOptions(ctx, engine.ScanOptions{
		Path:          scanPath,
		Excludes:      req.Excludes,
		EngineVersion: s.version,
	})
	if err != nil {
		writeError(w, http.StatusUnprocessableEntity, "scan_failed", err.Error())
		return
	}
	scanID, err := s.store.SaveScan(r.Context(), result.Inventory.Path, result, s.version)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "persist_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"scan_id":        scanID,
		"schema_version": result.SchemaVersion,
		"engine_version": result.EngineVersion,
		"complete":       result.Inventory.Coverage.Complete,
		"stats":          result.Stats,
		"coverage":       result.Inventory.Coverage,
		"warnings":       result.Warnings,
	})
}

func (s *Server) listScans(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("target")
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := parsePositiveInt(v); err == nil {
			limit = n
		}
	}
	scans, err := s.store.ListScans(r.Context(), target, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"scans": scans})
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request) {
	scanID, ok := scanIDParam(w, r)
	if !ok {
		return
	}
	summary, err := s.store.GetScan(r.Context(), scanID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "not_found", "scan not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) scanFindings(w http.ResponseWriter, r *http.Request) {
	scanID, ok := scanIDParam(w, r)
	if !ok {
		return
	}
	findings, err := s.store.ScanFindings(r.Context(), scanID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"findings": findings})
}

func (s *Server) scanDependencies(w http.ResponseWriter, r *http.Request) {
	scanID, ok := scanIDParam(w, r)
	if !ok {
		return
	}
	deps, err := s.store.ScanDependencies(r.Context(), scanID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"dependencies": deps})
}

func (s *Server) scanSBOM(w http.ResponseWriter, r *http.Request) {
	scanID, ok := scanIDParam(w, r)
	if !ok {
		return
	}
	summary, err := s.store.GetScan(r.Context(), scanID)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "scan not found")
		return
	}
	deps, err := s.store.ScanDependencies(r.Context(), scanID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	edges, err := s.store.ScanEdges(r.Context(), scanID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	inventory := model.Inventory{
		Path:         summary.Target,
		GeneratedAt:  summary.CreatedAt,
		Dependencies: deps,
		Edges:        edges,
	}
	artifact, err := report.CycloneDX(inventory, report.Options{EngineVersion: s.version})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "render_error", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(artifact)
}

func (s *Server) scanSARIF(w http.ResponseWriter, r *http.Request) {
	scanID, ok := scanIDParam(w, r)
	if !ok {
		return
	}
	findings, err := s.store.ScanFindings(r.Context(), scanID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	artifact, err := report.SARIF(findings, s.version)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "render_error", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(artifact)
}

func (s *Server) scanDiff(w http.ResponseWriter, r *http.Request) {
	scanID, ok := scanIDParam(w, r)
	if !ok {
		return
	}
	against := r.URL.Query().Get("against")
	againstID, err := uuid.Parse(against)
	if err != nil {
		writeError(w, http.StatusBadRequest, "validation_error", "query parameter 'against' (scan uuid) is required")
		return
	}
	diff, err := s.store.Diff(r.Context(), againstID, scanID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"diff": diff})
}

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	target := q.Get("target")
	if target == "" {
		writeError(w, http.StatusBadRequest, "validation_error", "query parameter 'target' is required")
		return
	}
	limit := 200
	if v := q.Get("limit"); v != "" {
		if n, err := parsePositiveInt(v); err == nil {
			limit = n
		}
	}
	findings, err := s.store.Findings(r.Context(), target, q.Get("severity"), q.Get("source"), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"findings": findings})
}

// resolveScanPath anchors relative paths to the configured scan root and
// rejects anything that escapes it.
func (s *Server) resolveScanPath(raw string) (string, error) {
	path := raw
	if !filepath.IsAbs(path) {
		path = filepath.Join(s.scanRoot, path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("path %q is invalid", raw)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	rel, err := filepath.Rel(s.scanRoot, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", errors.New("path is outside the allowed scan root")
	}
	info, err := os.Stat(abs)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("path %q is not a readable directory", raw)
	}
	return abs, nil
}

func scanIDParam(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue("scanID"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "validation_error", "invalid scan id")
		return uuid.Nil, false
	}
	return id, true
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{"code": code, "message": message},
	})
}
