// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package astgo

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
)

func TestAnalyzeDetectsTaintInsecureTLSAndHTTPServer(t *testing.T) {
	dir := t.TempDir()
	vulnGo := `package main

import (
	"crypto/tls"
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"
)

func handler(w http.ResponseWriter, r *http.Request, db *sql.DB) {
	name := r.URL.Query().Get("user")
	query := fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name)
	_, _ = db.Query(query)
	_ = exec.Command("sh", "-c", name)

	// safe parameterized query should not trigger AST-GO-001
	_, _ = db.Query("SELECT * FROM users WHERE name = ?", name)

	_ = &tls.Config{
		InsecureSkipVerify: true, // should trigger AST-GO-002
	}
	_ = &http.Server{Addr: ":8080"} // should trigger AST-GO-003
}

func safeServer() {
	_ = &http.Server{
		Addr:              ":8443",
		ReadHeaderTimeout: 5,
	}
}
`
	if err := os.WriteFile(filepath.Join(dir, "app.go"), []byte(vulnGo), 0o600); err != nil {
		t.Fatal(err)
	}

	s := NewScanner()
	res, err := s.Scan(context.Background(), ScanOptions{Target: dir, Config: config.Default()})
	if err != nil {
		t.Fatal(err)
	}

	counts := map[string]int{}
	for _, f := range res.Findings {
		counts[f.RuleID]++
	}
	if counts[RuleHTTPInputToSink] != 2 {
		t.Fatalf("expected 2 AST-GO-001 findings (db.Query + exec.Command, excluding parameterized), got %d: %+v", counts[RuleHTTPInputToSink], res.Findings)
	}
	if counts[RuleInsecureTLSConfig] != 1 {
		t.Fatalf("expected 1 AST-GO-002 finding, got %d", counts[RuleInsecureTLSConfig])
	}
	if counts[RuleUnboundedHTTPServer] != 1 {
		t.Fatalf("expected 1 AST-GO-003 finding (ignoring server with ReadHeaderTimeout), got %d", counts[RuleUnboundedHTTPServer])
	}
}

func TestAnalyzeHonorsInlineIgnoreAndComments(t *testing.T) {
	dir := t.TempDir()
	code := `package main

import "crypto/tls"

func example() {
	// _ = &tls.Config{InsecureSkipVerify: true}
	_ = &tls.Config{InsecureSkipVerify: true} // dvs:ignore AST-GO-002 reason="intentional local test"
}
`
	if err := os.WriteFile(filepath.Join(dir, "ignored.go"), []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}

	s := NewScanner()
	res, err := s.Scan(context.Background(), ScanOptions{Target: dir, Config: config.Default()})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings after comment + inline ignore, got %+v", res.Findings)
	}
}
