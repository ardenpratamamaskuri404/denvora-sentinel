// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package storage provides an optional pure-Go SQLite persistence layer for
// sanitized Denvora Sentinel scan metadata, findings, and pruning.
package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	_ "modernc.org/sqlite" // Pure-Go SQLite driver (no CGO required).
)

// ErrScanNotFound indicates no stored scan matched the requested scan ID.
var ErrScanNotFound = errors.New("scan not found in local history")

// Store persists and queries sanitized scan metadata and findings in SQLite.
type Store struct {
	db     *sql.DB
	dbPath string
}

// DefaultDBPath resolves the default per-user SQLite history path, honoring DVS_DB_PATH.
func DefaultDBPath() (string, error) {
	if env := strings.TrimSpace(os.Getenv("DVS_DB_PATH")); env != "" {
		return env, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config directory: %w", err)
	}
	return filepath.Join(base, "denvora-sentinel", "history.db"), nil
}

// Open initializes or opens the pure-Go SQLite history database at dbPath.
func Open(dbPath string) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" {
		var err error
		dbPath, err = DefaultDBPath()
		if err != nil {
			return nil, err
		}
	}

	if dbPath != ":memory:" {
		dir := filepath.Dir(dbPath)
		if dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("create history directory %q: %w", dir, err)
			}
		}
		if f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0o600); err == nil { // #nosec G304 -- dbPath is configured sentinel history DB path.
			_ = f.Close()
		}
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite history db: %w", err)
	}
	db.SetMaxOpenConns(1)

	store := &Store{db: db, dbPath: dbPath}
	if err := store.initSchema(context.Background()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return store, nil
}

// Path returns the resolved database path.
func (s *Store) Path() string {
	return s.dbPath
}

// Close closes the underlying SQLite handle.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) initSchema(ctx context.Context) error {
	stmts := []string{
		`PRAGMA foreign_keys = ON;`,
		`CREATE TABLE IF NOT EXISTS scans (
			id TEXT PRIMARY KEY,
			target TEXT NOT NULL,
			started_at TEXT NOT NULL,
			finished_at TEXT,
			duration_ms INTEGER NOT NULL,
			status TEXT NOT NULL,
			rule_set_version TEXT NOT NULL,
			modules_json TEXT NOT NULL,
			offline INTEGER NOT NULL,
			finding_count INTEGER NOT NULL,
			report_json TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at DESC);`,
		`CREATE TABLE IF NOT EXISTS findings (
			scan_id TEXT NOT NULL,
			id TEXT NOT NULL,
			rule_id TEXT NOT NULL,
			module TEXT NOT NULL,
			title TEXT NOT NULL,
			description TEXT NOT NULL,
			severity TEXT NOT NULL,
			confidence TEXT NOT NULL,
			path TEXT NOT NULL,
			line INTEGER NOT NULL,
			evidence TEXT NOT NULL,
			remediation TEXT NOT NULL,
			references_json TEXT NOT NULL,
			PRIMARY KEY (scan_id, id),
			FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
		);`,
		`CREATE INDEX IF NOT EXISTS idx_findings_scan_sev ON findings(scan_id, severity);`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("init sqlite schema: %w", err)
		}
	}
	return nil
}

// SaveReport stores a sanitized Report (metadata and redacted findings only) inside a transaction.
func (s *Store) SaveReport(ctx context.Context, rep findings.Report) error {
	for _, f := range rep.Findings {
		if err := f.Validate(); err != nil {
			return fmt.Errorf("refuse persisting invalid finding: %w", err)
		}
	}

	modsJSON, err := json.Marshal(rep.Scan.Modules)
	if err != nil {
		return fmt.Errorf("marshal scan modules: %w", err)
	}
	repJSON, err := json.Marshal(rep)
	if err != nil {
		return fmt.Errorf("marshal sanitized report: %w", err)
	}

	finishedStr := ""
	if rep.Scan.FinishedAt != nil {
		finishedStr = rep.Scan.FinishedAt.UTC().Format(time.RFC3339Nano)
	}
	offlineInt := 0
	if rep.Scan.Offline {
		offlineInt = 1
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(ctx, `
		INSERT OR REPLACE INTO scans (
			id, target, started_at, finished_at, duration_ms, status,
			rule_set_version, modules_json, offline, finding_count, report_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rep.Scan.ID,
		rep.Scan.Target,
		rep.Scan.StartedAt.UTC().Format(time.RFC3339Nano),
		finishedStr,
		rep.Scan.DurationMs,
		string(rep.Scan.Status),
		rep.Scan.RuleSetVersion,
		string(modsJSON),
		offlineInt,
		rep.Scan.FindingCount,
		string(repJSON),
	)
	if err != nil {
		return fmt.Errorf("insert scan metadata: %w", err)
	}

	_, err = tx.ExecContext(ctx, `DELETE FROM findings WHERE scan_id = ?`, rep.Scan.ID)
	if err != nil {
		return err
	}

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO findings (
			scan_id, id, rule_id, module, title, description,
			severity, confidence, path, line, evidence, remediation, references_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()

	for _, f := range rep.Findings {
		refsJSON, err := json.Marshal(f.References)
		if err != nil {
			return err
		}
		if _, err := stmt.ExecContext(ctx,
			rep.Scan.ID,
			f.ID,
			f.RuleID,
			f.Module,
			f.Title,
			f.Description,
			string(f.Severity),
			string(f.Confidence),
			f.Path,
			f.Line,
			f.Evidence,
			f.Remediation,
			string(refsJSON),
		); err != nil {
			return fmt.Errorf("insert finding %s: %w", f.ID, err)
		}
	}

	return tx.Commit()
}

// ListScans returns stored scan metadata ordered newest first.
func (s *Store) ListScans(ctx context.Context, limit int) ([]findings.Scan, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, target, started_at, finished_at, duration_ms, status,
		       rule_set_version, modules_json, offline, finding_count
		FROM scans
		ORDER BY started_at DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []findings.Scan
	for rows.Next() {
		var (
			sc                              findings.Scan
			startedStr, finishedStr, modsJS string
			offlineInt                      int
		)
		if err := rows.Scan(
			&sc.ID, &sc.Target, &startedStr, &finishedStr, &sc.DurationMs,
			&sc.Status, &sc.RuleSetVersion, &modsJS, &offlineInt, &sc.FindingCount,
		); err != nil {
			return nil, err
		}
		if ts, err := time.Parse(time.RFC3339Nano, startedStr); err == nil {
			sc.StartedAt = ts
		}
		if finishedStr != "" {
			if ts, err := time.Parse(time.RFC3339Nano, finishedStr); err == nil {
				tCopy := ts
				sc.FinishedAt = &tCopy
			}
		}
		_ = json.Unmarshal([]byte(modsJS), &sc.Modules)
		sc.Offline = offlineInt != 0
		out = append(out, sc)
	}
	return out, rows.Err()
}

// GetReport retrieves a full sanitized Report by scanID (or the most recent scan when scanID is empty).
func (s *Store) GetReport(ctx context.Context, scanID string) (findings.Report, error) {
	var row *sql.Row
	if strings.TrimSpace(scanID) == "" {
		row = s.db.QueryRowContext(ctx, `SELECT report_json FROM scans ORDER BY started_at DESC LIMIT 1`)
	} else {
		row = s.db.QueryRowContext(ctx, `SELECT report_json FROM scans WHERE id = ? LIMIT 1`, strings.TrimSpace(scanID))
	}
	var raw string
	if err := row.Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return findings.Report{}, ErrScanNotFound
		}
		return findings.Report{}, err
	}
	var rep findings.Report
	if err := json.Unmarshal([]byte(raw), &rep); err != nil {
		return findings.Report{}, fmt.Errorf("decode stored report: %w", err)
	}
	return rep, nil
}

// ListFindings queries persisted findings optionally filtered by scanID and severity.
func (s *Store) ListFindings(ctx context.Context, scanID string, severity findings.Severity, limit int) ([]findings.Finding, error) {
	if limit <= 0 {
		limit = 200
	}
	scanFilter := strings.TrimSpace(scanID)
	sevFilter := strings.TrimSpace(string(severity))

	rows, err := s.db.QueryContext(ctx, `
		SELECT f.id, f.rule_id, f.module, f.title, f.description,
		       f.severity, f.confidence, f.path, f.line, f.evidence, f.remediation, f.references_json
		FROM findings f
		JOIN scans s ON s.id = f.scan_id
		WHERE (? = '' OR f.scan_id = ?)
		  AND (? = '' OR f.severity = ?)
		ORDER BY s.started_at DESC, f.path ASC, f.line ASC, f.rule_id ASC
		LIMIT ?`,
		scanFilter, scanFilter, sevFilter, sevFilter, limit,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []findings.Finding
	for rows.Next() {
		var (
			f      findings.Finding
			refsJS string
		)
		if err := rows.Scan(
			&f.ID, &f.RuleID, &f.Module, &f.Title, &f.Description,
			&f.Severity, &f.Confidence, &f.Path, &f.Line, &f.Evidence, &f.Remediation, &refsJS,
		); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(refsJS), &f.References)
		out = append(out, f)
	}
	return out, rows.Err()
}

// PruneOlderThan deletes scans started prior to cutoff along with cascaded findings.
func (s *Store) PruneOlderThan(ctx context.Context, cutoff time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM scans WHERE started_at < ?`, cutoff.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PruneRetention removes scans older than retentionDays (no-op if retentionDays <= 0).
func (s *Store) PruneRetention(ctx context.Context, retentionDays int) (int64, error) {
	if retentionDays <= 0 {
		return 0, nil
	}
	return s.PruneOlderThan(ctx, time.Now().UTC().Add(-time.Duration(retentionDays)*24*time.Hour))
}

// ClearAll deletes all stored scan history and findings.
func (s *Store) ClearAll(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM scans`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
