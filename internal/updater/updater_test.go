// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package updater

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func buildTestArchive(t *testing.T, goos string, binBytes []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if goos == "windows" {
		zw := zip.NewWriter(&buf)
		w, err := zw.Create("dvs.exe")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(binBytes); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}

	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	if err := tw.WriteHeader(&tar.Header{
		Name: "./dvs",
		Mode: 0o755,
		Size: int64(len(binBytes)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(binBytes); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestCheckOrUpdateVerifiesDigestAndReplacesBinary(t *testing.T) {
	goos := runtime.GOOS
	goarch := runtime.GOARCH
	assetName := expectedArchiveName("1.5.0", goos, goarch)
	newPayload := []byte("denvora-sentinel-1.5.0-binary-content")
	archiveData := buildTestArchive(t, goos, newPayload)
	sum := sha256.Sum256(archiveData)
	sumsContent := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), assetName)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			_ = json.NewEncoder(w).Encode(ReleaseInfo{
				TagName: "v1.5.0",
				HTMLURL: srv.URL + "/releases/v1.5.0",
				Assets: []ReleaseAsset{
					{Name: assetName, BrowserDownloadURL: srv.URL + "/dl/" + assetName},
					{Name: "SHA256SUMS", BrowserDownloadURL: srv.URL + "/dl/SHA256SUMS"},
				},
			})
		case "/dl/" + assetName:
			_, _ = w.Write(archiveData)
		case "/dl/SHA256SUMS":
			_, _ = w.Write([]byte(sumsContent))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. CheckOnly succeeds without touching executable.
	checkRes, err := CheckOrUpdate(context.Background(), Options{
		CurrentVersion:   "1.0.0",
		GOOS:             goos,
		GOARCH:           goarch,
		LatestReleaseURL: srv.URL + "/latest",
		HTTPClient:       srv.Client(),
		CheckOnly:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !checkRes.UpdateAvailable || checkRes.Updated || checkRes.LatestVersion != "1.5.0" {
		t.Fatalf("unexpected check-only result: %+v", checkRes)
	}

	// 2. Full update verifies SHA-256 and swaps staged binary.
	targetName := "dvs"
	if goos == "windows" {
		targetName = "dvs.exe"
	}
	execPath := filepath.Join(t.TempDir(), targetName)
	if err := os.WriteFile(execPath, []byte("old-1.0.0"), 0o600); err != nil {
		t.Fatal(err)
	}

	updRes, err := CheckOrUpdate(context.Background(), Options{
		CurrentVersion:   "1.0.0",
		GOOS:             goos,
		GOARCH:           goarch,
		ExecutablePath:   execPath,
		LatestReleaseURL: srv.URL + "/latest",
		HTTPClient:       srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !updRes.Updated || !updRes.SHA256Verified {
		t.Fatalf("expected updated=true and sha256_verified=true, got %+v", updRes)
	}
	// #nosec G304 -- execPath is constructed inside t.TempDir().
	gotBytes, err := os.ReadFile(execPath)
	if err != nil || !bytes.Equal(gotBytes, newPayload) {
		t.Fatalf("expected replaced binary %q, got %q (err=%v)", newPayload, gotBytes, err)
	}
}

func TestCheckOrUpdateRejectsChecksumMismatch(t *testing.T) {
	goos := runtime.GOOS
	goarch := runtime.GOARCH
	assetName := expectedArchiveName("1.5.0", goos, goarch)
	archiveData := buildTestArchive(t, goos, []byte("tampered-binary"))

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest":
			_ = json.NewEncoder(w).Encode(ReleaseInfo{
				TagName: "v1.5.0",
				Assets: []ReleaseAsset{
					{Name: assetName, BrowserDownloadURL: srv.URL + "/dl/" + assetName},
					{Name: "SHA256SUMS", BrowserDownloadURL: srv.URL + "/dl/SHA256SUMS"},
				},
			})
		case "/dl/" + assetName:
			_, _ = w.Write(archiveData)
		case "/dl/SHA256SUMS":
			_, _ = w.Write([]byte(strings.Repeat("0", 64) + "  " + assetName + "\n"))
		}
	}))
	defer srv.Close()

	execPath := filepath.Join(t.TempDir(), "dvs")
	if err := os.WriteFile(execPath, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := CheckOrUpdate(context.Background(), Options{
		CurrentVersion:   "1.0.0",
		GOOS:             goos,
		GOARCH:           goarch,
		ExecutablePath:   execPath,
		LatestReleaseURL: srv.URL + "/latest",
		HTTPClient:       srv.Client(),
	})
	if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}
}

func TestValidateGitHubOriginBlocksUntrustedHostsAndHTTP(t *testing.T) {
	for _, bad := range []string{
		"http://github.com/ardenpratamamaskuri404/denvora-sentinel/releases/download/v1.5.1/dvs.zip",
		"https://evil-mirror.example.com/dvs.zip",
		"ftp://github.com/file.zip",
	} {
		if err := validateGitHubOrigin(bad); err == nil {
			t.Fatalf("expected untrusted origin error for %q", bad)
		}
	}
	for _, good := range []string{
		DefaultLatestReleaseURL,
		"https://github.com/ardenpratamamaskuri404/denvora-sentinel/releases/download/v1.5.1/SHA256SUMS",
		"https://release-assets.githubusercontent.com/github-production-release-asset/123",
	} {
		if err := validateGitHubOrigin(good); err != nil {
			t.Fatalf("expected trusted GitHub origin %q to pass, got %v", good, err)
		}
	}
}
