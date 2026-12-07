package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/rastor-sec/engine/internal/engine"
	"github.com/rastor-sec/engine/internal/model"
)

// ScanSummary is a persisted scan without its artifact payloads.
type ScanSummary struct {
	ID                 uuid.UUID      `json:"id"`
	Target             string         `json:"target"`
	CreatedAt          time.Time      `json:"created_at"`
	DurationMS         int64          `json:"duration_ms"`
	Dependencies       int            `json:"dependencies"`
	Findings           int            `json:"findings"`
	Reachable          int            `json:"reachable"`
	Reachability       map[string]int `json:"reachability"`
	ReachabilityStates map[string]int `json:"reachability_states"`
	Coverage           model.Coverage `json:"coverage"`
	BySeverity         map[string]int `json:"by_severity"`
	BySource           map[string]int `json:"by_source"`
	Warnings           []string       `json:"warnings"`
	EngineVersion      string         `json:"engine_version"`
	SchemaVersion      int            `json:"schema_version"`
}

// Store persists scans, findings and inventories in PostgreSQL.
type Store struct {
	pool *pgxpool.Pool
}

// Close releases the connection pool.
func (s *Store) Close() { s.pool.Close() }

// Exec runs a statement against the pool. It exists for maintenance tasks
// (health checks, test fixtures) and is not part of the public API surface.
func (s *Store) Exec(ctx context.Context, sql string, args ...any) error {
	_, err := s.pool.Exec(ctx, sql, args...)
	return err
}

// SaveScan persists a report and returns the scan identifier. Findings are
// deduplicated per target by fingerprint (first_seen/last_seen are maintained);
// repeated scans of the same target converge instead of duplicating rows.
func (s *Store) SaveScan(ctx context.Context, target string, report engine.Report, engineVersion string) (uuid.UUID, error) {
	if engineVersion == "" {
		engineVersion = report.EngineVersion
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	defer tx.Rollback(ctx)

	scanID := uuid.New()
	bySeverity, _ := json.Marshal(report.Stats.BySeverity)
	bySource, _ := json.Marshal(report.Stats.BySource)
	reachability, _ := json.Marshal(report.Stats.Reachability)
	reachabilityStates, _ := json.Marshal(report.Stats.ReachabilityStates)
	coverage, _ := json.Marshal(report.Inventory.Coverage)
	warnings, _ := json.Marshal(report.Warnings)
	if _, err := tx.Exec(ctx, `
		INSERT INTO scans (id, target, started_at, duration_ms, dependencies, findings, reachable,
		                   reachability, reachability_states, coverage, by_severity, by_source,
		                   warnings, engine_version, schema_version)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
		scanID, target, time.Now().Add(-time.Duration(report.Stats.DurationMS)*time.Millisecond),
		report.Stats.DurationMS, report.Stats.Dependencies, report.Stats.Findings,
		report.Stats.Reachable, reachability, reachabilityStates, coverage,
		bySeverity, bySource, warnings, engineVersion, report.SchemaVersion); err != nil {
		return uuid.Nil, fmt.Errorf("insert scan: %w", err)
	}

	for _, dep := range report.Inventory.Dependencies {
		if _, err := tx.Exec(ctx, `
			INSERT INTO scan_dependencies (scan_id, ecosystem, name, version, direct, scope, purl)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (scan_id, purl) DO NOTHING`,
			scanID, dep.Ecosystem, dep.Name, dep.Version, dep.Direct, dep.Scope, dep.PURL); err != nil {
			return uuid.Nil, fmt.Errorf("insert dependency: %w", err)
		}
	}

	for _, edge := range report.Inventory.Edges {
		if edge.From == "" || edge.To == "" {
			continue
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO scan_edges (scan_id, from_purl, to_purl) VALUES ($1, $2, $3)
			ON CONFLICT DO NOTHING`, scanID, edge.From, edge.To); err != nil {
			return uuid.Nil, fmt.Errorf("insert dependency edge: %w", err)
		}
	}

	for _, f := range report.Findings {
		findingID, err := upsertFinding(ctx, tx, target, f)
		if err != nil {
			return uuid.Nil, err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO scan_findings (scan_id, finding_id) VALUES ($1, $2)
			ON CONFLICT DO NOTHING`, scanID, findingID); err != nil {
			return uuid.Nil, fmt.Errorf("link finding: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return uuid.Nil, err
	}
	return scanID, nil
}

// upsertFinding inserts or refreshes a finding and returns its ID.
func upsertFinding(ctx context.Context, tx pgx.Tx, target string, f model.Finding) (uuid.UUID, error) {
	refs, _ := json.Marshal(f.ExternalRefs)
	evidence, _ := json.Marshal(f.Evidence)
	payload, _ := json.Marshal(f)
	var pkg any
	if f.Package != nil {
		pkg, _ = json.Marshal(f.Package)
	}
	var id uuid.UUID
	err := tx.QueryRow(ctx, `
		INSERT INTO findings (id, target, fingerprint, source, type, title, description, severity,
		                      priority, external_refs, cvss_score, cvss_vector, fix_version,
		                      reachable, reachability, package, evidence, tool_version, payload,
		                      first_seen_at, last_seen_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, now(), now())
		ON CONFLICT (target, fingerprint) DO UPDATE SET
			title = EXCLUDED.title,
			description = EXCLUDED.description,
			severity = EXCLUDED.severity,
			priority = EXCLUDED.priority,
			external_refs = EXCLUDED.external_refs,
			cvss_score = EXCLUDED.cvss_score,
			cvss_vector = EXCLUDED.cvss_vector,
			fix_version = EXCLUDED.fix_version,
			reachable = EXCLUDED.reachable,
			reachability = EXCLUDED.reachability,
			package = EXCLUDED.package,
			evidence = EXCLUDED.evidence,
			tool_version = EXCLUDED.tool_version,
			payload = EXCLUDED.payload,
			last_seen_at = now()
		RETURNING id`,
		uuid.New(), target, f.Fingerprint, f.Source, f.Type, f.Title, f.Description,
		f.Severity, f.Priority, refs, f.CVSSScore, f.CVSSVector, f.FixVersion,
		f.Reachable, string(f.Reachability), pkg, evidence, f.ToolVersion, payload).Scan(&id)
	if err != nil {
		return uuid.Nil, fmt.Errorf("upsert finding %q: %w", f.Fingerprint, err)
	}
	return id, nil
}

// ListScans returns scans for a target (or all targets when empty), newest first.
func (s *Store) ListScans(ctx context.Context, target string, limit int) ([]ScanSummary, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query := `
		SELECT id, target, created_at, duration_ms, dependencies, findings, reachable, reachability,
		       reachability_states, coverage, by_severity, by_source, warnings, engine_version,
		       schema_version
		FROM scans`
	args := []any{}
	if target != "" {
		query += ` WHERE target = $1`
		args = append(args, target)
	}
	query += fmt.Sprintf(` ORDER BY created_at DESC LIMIT %d`, limit)
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSummaries(rows)
}

// GetScan returns one scan summary.
func (s *Store) GetScan(ctx context.Context, id uuid.UUID) (ScanSummary, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, target, created_at, duration_ms, dependencies, findings, reachable, reachability,
		       reachability_states, coverage, by_severity, by_source, warnings, engine_version,
		       schema_version
		FROM scans WHERE id = $1`, id)
	if err != nil {
		return ScanSummary{}, err
	}
	defer rows.Close()
	summaries, err := scanSummaries(rows)
	if err != nil {
		return ScanSummary{}, err
	}
	if len(summaries) == 0 {
		return ScanSummary{}, pgx.ErrNoRows
	}
	return summaries[0], nil
}

// ScanDependencies returns the inventory captured by a scan.
func (s *Store) ScanDependencies(ctx context.Context, scanID uuid.UUID) ([]model.Dependency, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT ecosystem, name, version, direct, scope, purl
		FROM scan_dependencies WHERE scan_id = $1
		ORDER BY ecosystem, name`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var deps []model.Dependency
	for rows.Next() {
		var dep model.Dependency
		if err := rows.Scan(&dep.Ecosystem, &dep.Name, &dep.Version, &dep.Direct, &dep.Scope, &dep.PURL); err != nil {
			return nil, err
		}
		deps = append(deps, dep)
	}
	return deps, rows.Err()
}

// ScanEdges returns the dependency graph captured by a scan.
func (s *Store) ScanEdges(ctx context.Context, scanID uuid.UUID) ([]model.DependencyEdge, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT from_purl, to_purl FROM scan_edges WHERE scan_id = $1
		ORDER BY from_purl, to_purl`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var edges []model.DependencyEdge
	for rows.Next() {
		var edge model.DependencyEdge
		if err := rows.Scan(&edge.From, &edge.To); err != nil {
			return nil, err
		}
		edges = append(edges, edge)
	}
	return edges, rows.Err()
}

// ScanFindings returns the findings captured by a scan.
func (s *Store) ScanFindings(ctx context.Context, scanID uuid.UUID) ([]model.Finding, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT f.fingerprint, f.source, f.type, f.title, f.description, f.severity, f.priority,
		       f.external_refs, f.cvss_score, f.cvss_vector, f.fix_version, f.reachable, f.reachability,
		       f.package, f.evidence, f.tool_version, f.payload
		FROM findings f
		JOIN scan_findings sf ON sf.finding_id = f.id
		WHERE sf.scan_id = $1
		ORDER BY f.priority DESC, f.title`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFindings(rows)
}

// Findings returns stored findings for a target with optional filters.
func (s *Store) Findings(ctx context.Context, target, severity, source string, limit int) ([]model.Finding, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	query := `
		SELECT fingerprint, source, type, title, description, severity, priority,
		       external_refs, cvss_score, cvss_vector, fix_version, reachable, reachability,
		       package, evidence, tool_version, payload
		FROM findings WHERE target = $1`
	args := []any{target}
	if severity != "" {
		query += ` AND severity = $2`
		args = append(args, severity)
	}
	if source != "" {
		query += fmt.Sprintf(` AND source = $%d`, len(args)+1)
		args = append(args, source)
	}
	query += fmt.Sprintf(` ORDER BY priority DESC, title LIMIT %d`, limit)
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFindings(rows)
}

// Diff computes the finding-set difference between two scans of the same target.
func (s *Store) Diff(ctx context.Context, previous, current uuid.UUID) (engine.Diff, error) {
	prevRows, err := s.pool.Query(ctx, `
		SELECT f.fingerprint FROM scan_findings sf JOIN findings f ON f.id = sf.finding_id
		WHERE sf.scan_id = $1`, previous)
	if err != nil {
		return engine.Diff{}, err
	}
	prev := map[string]bool{}
	for prevRows.Next() {
		var fp string
		if err := prevRows.Scan(&fp); err != nil {
			prevRows.Close()
			return engine.Diff{}, err
		}
		prev[fp] = true
	}
	prevRows.Close()
	if err := prevRows.Err(); err != nil {
		return engine.Diff{}, err
	}

	currRows, err := s.pool.Query(ctx, `
		SELECT f.fingerprint FROM scan_findings sf JOIN findings f ON f.id = sf.finding_id
		WHERE sf.scan_id = $1`, current)
	if err != nil {
		return engine.Diff{}, err
	}
	curr := map[string]bool{}
	for currRows.Next() {
		var fp string
		if err := currRows.Scan(&fp); err != nil {
			currRows.Close()
			return engine.Diff{}, err
		}
		curr[fp] = true
	}
	currRows.Close()
	if err := currRows.Err(); err != nil {
		return engine.Diff{}, err
	}
	return engine.DiffFromSets(prev, curr), nil
}

func scanSummaries(rows pgx.Rows) ([]ScanSummary, error) {
	out := make([]ScanSummary, 0, 16)
	for rows.Next() {
		var s ScanSummary
		var bySeverity, bySource, reachability, reachabilityStates, coverage, warnings []byte
		if err := rows.Scan(&s.ID, &s.Target, &s.CreatedAt, &s.DurationMS, &s.Dependencies,
			&s.Findings, &s.Reachable, &reachability, &reachabilityStates, &coverage,
			&bySeverity, &bySource, &warnings, &s.EngineVersion, &s.SchemaVersion); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(bySeverity, &s.BySeverity)
		_ = json.Unmarshal(bySource, &s.BySource)
		_ = json.Unmarshal(reachability, &s.Reachability)
		_ = json.Unmarshal(reachabilityStates, &s.ReachabilityStates)
		_ = json.Unmarshal(coverage, &s.Coverage)
		_ = json.Unmarshal(warnings, &s.Warnings)
		out = append(out, s)
	}
	return out, rows.Err()
}

func scanFindings(rows pgx.Rows) ([]model.Finding, error) {
	out := make([]model.Finding, 0, 64)
	for rows.Next() {
		var f model.Finding
		var refs, evidence, pkg, payload []byte
		var reach string
		if err := rows.Scan(&f.Fingerprint, &f.Source, &f.Type, &f.Title, &f.Description,
			&f.Severity, &f.Priority, &refs, &f.CVSSScore, &f.CVSSVector, &f.FixVersion,
			&f.Reachable, &reach, &pkg, &evidence, &f.ToolVersion, &payload); err != nil {
			return nil, err
		}
		f.Reachability = model.ReachabilityEvidence(reach)
		_ = json.Unmarshal(refs, &f.ExternalRefs)
		_ = json.Unmarshal(evidence, &f.Evidence)
		if len(pkg) > 0 && string(pkg) != "null" {
			var ref model.PackageRef
			if err := json.Unmarshal(pkg, &ref); err == nil {
				f.Package = &ref
			}
		}
		// Rows written before payloads existed only have the flattened
		// columns; keep that fallback so old scans remain readable.
		if len(payload) > 0 && string(payload) != "null" {
			_ = json.Unmarshal(payload, &f)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}
