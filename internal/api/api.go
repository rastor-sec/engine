// Package api exposes the engine over HTTP.
//
// The API is intentionally small: it runs scans synchronously and serves the
// persisted results (findings, inventories, SBOMs, SARIF and diffs). It is
// meant to run behind the SaaS control plane or as a local service.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/rastro-sec/engine/internal/engine"
	"github.com/rastro-sec/engine/internal/model"
	"github.com/rastro-sec/engine/internal/report"
	"github.com/rastro-sec/engine/internal/store"
)

// scanTimeout bounds an API-triggered scan.
const scanTimeout = 15 * time.Minute

// Server wires the store and the engine behind an http.Handler.
type Server struct {
	store   *store.Store
	engine  *engine.Engine
	version string
	token   string
}

// New builds the HTTP handler. When token is non-empty, every /v1 route
// requires "Authorization: Bearer <token>".
func New(st *store.Store, eng *engine.Engine, engineVersion, token string) http.Handler {
	s := &Server{store: st, engine: eng, version: engineVersion, token: token}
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
	return s.requireAuth(mux)
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	if s.token == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+s.token {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid or missing API token")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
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
	if info, err := os.Stat(req.Path); err != nil || !info.IsDir() {
		writeError(w, http.StatusBadRequest, "invalid_path", fmt.Sprintf("path %q is not a readable directory", req.Path))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), scanTimeout)
	defer cancel()

	result, err := s.engine.Scan(ctx, req.Path, req.Excludes)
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
		"scan_id":  scanID,
		"stats":    result.Stats,
		"warnings": result.Warnings,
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
	inventory := model.Inventory{
		Path:         summary.Target,
		GeneratedAt:  summary.CreatedAt,
		Dependencies: deps,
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
