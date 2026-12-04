// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
)

func TestScanCleanProjectAndSampleDepsOffline(t *testing.T) {
	sc, err := NewScanner()
	if err != nil {
		t.Fatalf("NewScanner failed: %v", err)
	}

	cleanDir := filepath.Join("..", "..", "..", "testdata", "clean-project")
	cleanRes, err := sc.Scan(context.Background(), ScanOptions{
		Target:  cleanDir,
		Config:  config.Default(),
		Offline: true,
	})
	if err != nil {
		t.Fatalf("clean scan failed: %v", err)
	}
	if len(cleanRes.Findings) != 0 {
		t.Fatalf("expected 0 offline findings in clean-project, got %+v", cleanRes.Findings)
	}
	if cleanRes.LiveDataAvailable {
		t.Fatal("offline scan must report LiveDataAvailable=false")
	}

	sampleDir := filepath.Join("..", "..", "..", "testdata", "sample-deps")
	sampleRes, err := sc.Scan(context.Background(), ScanOptions{
		Target:  sampleDir,
		Config:  config.Default(),
		Offline: true,
	})
	if err != nil {
		t.Fatalf("sample scan failed: %v", err)
	}
	if sampleRes.FilesScanned != 3 || sampleRes.PackagesChecked != 6 {
		t.Fatalf("expected 3 manifests & 6 packages, got files=%d pkgs=%d", sampleRes.FilesScanned, sampleRes.PackagesChecked)
	}
	if len(sampleRes.Findings) != 6 {
		t.Fatalf("expected 6 offline snapshot findings, got %d: %+v", len(sampleRes.Findings), sampleRes.Findings)
	}

	hasUnavailableDiag := false
	for _, d := range sampleRes.Diagnostics {
		if d.Code == "ADVISORY_DATA_UNAVAILABLE" {
			hasUnavailableDiag = true
		}
	}
	if !hasUnavailableDiag {
		t.Fatal("expected ADVISORY_DATA_UNAVAILABLE diagnostic in offline mode")
	}
}

func TestScanOnlineCleanReportsAdvisoryCheckComplete(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			_, _ = w.Write([]byte(`{"results":[{"vulns":[]}]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	sc, err := NewScanner()
	if err != nil {
		t.Fatal(err)
	}
	sc.Client().OSVBaseURL = srv.URL

	cleanDir := filepath.Join("..", "..", "..", "testdata", "clean-project")
	res, err := sc.Scan(context.Background(), ScanOptions{
		Target:  cleanDir,
		Config:  config.Default(),
		Offline: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.LiveDataAvailable || res.AdvisorySource != "osv.dev" {
		t.Fatalf("expected LiveDataAvailable=true from osv.dev, got %+v", res)
	}
	hasComplete := false
	for _, d := range res.Diagnostics {
		if d.Code == "ADVISORY_CHECK_COMPLETE" {
			hasComplete = true
		}
	}
	if !hasComplete {
		t.Fatal("expected ADVISORY_CHECK_COMPLETE diagnostic when online lookup succeeds")
	}
}
