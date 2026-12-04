// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package updater implements verified self-update checks and binary replacement
// against GitHub Releases (with strict SHA-256 digest verification).
package updater

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultLatestReleaseURL points to the canonical GitHub Releases latest endpoint.
	DefaultLatestReleaseURL = "https://api.github.com/repos/ardenpratamamaskuri404/denvora-sentinel/releases/latest"
	maxAPIResponseBytes     = 2 << 20
	maxArchiveBytes         = 64 << 20
	maxBinaryBytes          = 64 << 20
)

// Options configures update checking and installation.
type Options struct {
	CurrentVersion   string
	GOOS             string
	GOARCH           string
	ExecutablePath   string
	LatestReleaseURL string
	HTTPClient       *http.Client
	CheckOnly        bool
}

// ReleaseAsset describes a downloadable asset from GitHub Releases.
type ReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

// ReleaseInfo summarizes a parsed GitHub Release metadata payload.
type ReleaseInfo struct {
	TagName string         `json:"tag_name"`
	HTMLURL string         `json:"html_url"`
	Assets  []ReleaseAsset `json:"assets"`
}

// Result reports the outcome of a check or self-update operation.
type Result struct {
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version"`
	UpdateAvailable bool   `json:"update_available"`
	Updated         bool   `json:"updated"`
	AssetName       string `json:"asset_name,omitempty"`
	SHA256Verified  bool   `json:"sha256_verified"`
	ExecutablePath  string `json:"executable_path,omitempty"`
	ReleaseURL      string `json:"release_url,omitempty"`
}

// CheckOrUpdate queries the latest release metadata and—unless CheckOnly is set—
// downloads, verifies SHA-256 checksums, and replaces the target binary.
func CheckOrUpdate(ctx context.Context, opts Options) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := opts.GOARCH
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	apiURL := strings.TrimSpace(opts.LatestReleaseURL)
	strictOrigin := apiURL == "" || apiURL == DefaultLatestReleaseURL
	if apiURL == "" {
		apiURL = DefaultLatestReleaseURL
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: 60 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("stopped after 5 redirects")
				}
				if strictOrigin {
					return validateGitHubOrigin(req.URL.String())
				}
				return nil
			},
		}
	}

	if strictOrigin {
		if err := validateGitHubOrigin(apiURL); err != nil {
			return Result{}, err
		}
	}

	rel, err := fetchLatestRelease(ctx, client, apiURL)
	if err != nil {
		return Result{}, err
	}

	latestVer := strings.TrimPrefix(strings.TrimSpace(rel.TagName), "v")
	curVer := strings.TrimPrefix(strings.TrimSpace(opts.CurrentVersion), "v")
	if latestVer == "" {
		return Result{}, errors.New("latest release tag is empty")
	}

	updateAvail := compareSemVer(latestVer, curVer) > 0
	assetName := expectedArchiveName(latestVer, goos, goarch)
	res := Result{
		CurrentVersion:  curVer,
		LatestVersion:   latestVer,
		UpdateAvailable: updateAvail,
		AssetName:       assetName,
		ReleaseURL:      rel.HTMLURL,
	}

	if opts.CheckOnly || !updateAvail {
		return res, nil
	}

	execPath := strings.TrimSpace(opts.ExecutablePath)
	if execPath == "" {
		p, err := os.Executable()
		if err != nil {
			return res, fmt.Errorf("resolve executable path: %w", err)
		}
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			p = resolved
		}
		execPath = p
	}
	res.ExecutablePath = execPath

	archiveAsset, ok := findAsset(rel.Assets, assetName)
	if !ok {
		return res, fmt.Errorf("release %s does not include binary archive %s", rel.TagName, assetName)
	}
	sumsAsset, ok := findAsset(rel.Assets, "SHA256SUMS")
	if !ok {
		return res, fmt.Errorf("release %s missing SHA256SUMS checksum file", rel.TagName)
	}

	if strictOrigin {
		if err := validateGitHubOrigin(sumsAsset.BrowserDownloadURL); err != nil {
			return res, fmt.Errorf("untrusted SHA256SUMS asset URL: %w", err)
		}
		if err := validateGitHubOrigin(archiveAsset.BrowserDownloadURL); err != nil {
			return res, fmt.Errorf("untrusted release archive URL: %w", err)
		}
	}

	sumsBytes, err := downloadBytes(ctx, client, sumsAsset.BrowserDownloadURL, maxAPIResponseBytes)
	if err != nil {
		return res, fmt.Errorf("download SHA256SUMS: %w", err)
	}
	expectedHash, err := parseSHA256Sums(sumsBytes, assetName)
	if err != nil {
		return res, err
	}

	archiveBytes, err := downloadBytes(ctx, client, archiveAsset.BrowserDownloadURL, maxArchiveBytes)
	if err != nil {
		return res, fmt.Errorf("download %s: %w", assetName, err)
	}
	actualSum := sha256.Sum256(archiveBytes)
	actualHash := hex.EncodeToString(actualSum[:])
	if !strings.EqualFold(actualHash, expectedHash) {
		return res, fmt.Errorf("SHA-256 mismatch for %s: expected %s, got %s", assetName, expectedHash, actualHash)
	}
	res.SHA256Verified = true

	binName := "dvs"
	if goos == "windows" {
		binName = "dvs.exe"
	}
	binBytes, err := extractBinary(archiveBytes, assetName, binName)
	if err != nil {
		return res, err
	}

	if err := replaceBinary(execPath, binBytes, goos); err != nil {
		return res, err
	}
	res.Updated = true
	return res, nil
}

func expectedArchiveName(version, goos, goarch string) string {
	ext := ".tar.gz"
	if goos == "windows" {
		ext = ".zip"
	}
	return fmt.Sprintf("denvora-sentinel_%s_%s_%s%s", version, goos, goarch, ext)
}

func validateGitHubOrigin(rawURL string) error {
	u, err := neturl.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme != "https" {
		return fmt.Errorf("release downloads require https:// URL, got %q", rawURL)
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "api.github.com", "github.com", "objects.githubusercontent.com",
		"release-assets.githubusercontent.com", "github-releases.githubusercontent.com":
		return nil
	default:
		if strings.HasSuffix(host, ".githubusercontent.com") {
			return nil
		}
		return fmt.Errorf("host %q is not an official GitHub release origin", host)
	}
}

func fetchLatestRelease(ctx context.Context, client *http.Client, url string) (ReleaseInfo, error) {
	// #nosec G107,G704 -- URL validated against DefaultLatestReleaseURL/trusted GitHub origins above.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ReleaseInfo{}, fmt.Errorf("build release request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "denvora-sentinel-updater/1.5")

	// #nosec G704 -- URL validated against trusted GitHub release origins above.
	resp, err := client.Do(req)
	if err != nil {
		return ReleaseInfo{}, fmt.Errorf("query latest release: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return ReleaseInfo{}, fmt.Errorf("release endpoint returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes))
	if err != nil {
		return ReleaseInfo{}, fmt.Errorf("read release metadata: %w", err)
	}
	var info ReleaseInfo
	if err := json.Unmarshal(body, &info); err != nil {
		return ReleaseInfo{}, fmt.Errorf("decode release metadata: %w", err)
	}
	return info, nil
}

func downloadBytes(ctx context.Context, client *http.Client, url string, limit int64) ([]byte, error) {
	// #nosec G107,G704 -- asset URLs are origin-checked against official GitHub hosts when strictOrigin is set.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "denvora-sentinel-updater/1.5")
	// #nosec G704 -- asset URLs are origin-checked against official GitHub hosts above.
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

func findAsset(assets []ReleaseAsset, name string) (ReleaseAsset, bool) {
	for _, a := range assets {
		if a.Name == name {
			return a, true
		}
	}
	return ReleaseAsset{}, false
}

func parseSHA256Sums(data []byte, targetAsset string) (string, error) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		fileName := strings.TrimPrefix(fields[1], "*")
		if fileName == targetAsset {
			digest := strings.ToLower(strings.TrimSpace(fields[0]))
			if len(digest) != 64 {
				return "", fmt.Errorf("malformed SHA-256 digest in SHA256SUMS for %s", targetAsset)
			}
			return digest, nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("checksum entry for %s not found in SHA256SUMS", targetAsset)
}

func extractBinary(archive []byte, archiveName, binaryName string) ([]byte, error) {
	if strings.HasSuffix(archiveName, ".zip") {
		zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return nil, fmt.Errorf("open zip archive: %w", err)
		}
		for _, f := range zr.File {
			if filepath.Base(f.Name) != binaryName {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return nil, fmt.Errorf("read %s from zip: %w", binaryName, err)
			}
			// #nosec G110 -- read strictly bounded by maxBinaryBytes.
			data, readErr := io.ReadAll(io.LimitReader(rc, maxBinaryBytes))
			_ = rc.Close()
			if readErr != nil {
				return nil, readErr
			}
			return data, nil
		}
		return nil, fmt.Errorf("binary %s not found inside %s", binaryName, archiveName)
	}

	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("open gzip stream: %w", err)
	}
	defer func() { _ = gz.Close() }()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar entry: %w", err)
		}
		if hdr.Typeflag == tar.TypeReg && filepath.Base(hdr.Name) == binaryName {
			// #nosec G110 -- read strictly bounded by maxBinaryBytes.
			data, readErr := io.ReadAll(io.LimitReader(tr, maxBinaryBytes))
			if readErr != nil {
				return nil, readErr
			}
			return data, nil
		}
	}
	return nil, fmt.Errorf("binary %s not found inside %s", binaryName, archiveName)
}

func replaceBinary(execPath string, newBinary []byte, goos string) error {
	dir := filepath.Dir(execPath)
	base := filepath.Base(execPath)
	tmpFile, err := os.CreateTemp(dir, base+".update-*")
	if err != nil {
		return fmt.Errorf("stage updated binary in %s: %w", dir, err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(newBinary); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write updated binary: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("flush updated binary: %w", err)
	}
	// #nosec G302 -- installed CLI binary requires executable permission (0o755).
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return fmt.Errorf("chmod updated binary: %w", err)
	}

	if goos == "windows" {
		oldPath := execPath + ".old"
		_ = os.Remove(oldPath)
		if _, statErr := os.Stat(execPath); statErr == nil {
			if err := os.Rename(execPath, oldPath); err != nil {
				return fmt.Errorf("backup running executable before swap: %w", err)
			}
		}
		if err := os.Rename(tmpPath, execPath); err != nil {
			_ = os.Rename(oldPath, execPath)
			return fmt.Errorf("activate updated executable: %w", err)
		}
		cleanupTmp = false
		_ = os.Remove(oldPath)
		return nil
	}

	if err := os.Rename(tmpPath, execPath); err != nil {
		return fmt.Errorf("replace executable %s: %w", execPath, err)
	}
	cleanupTmp = false
	return nil
}

// compareSemVer compares two v-stripped SemVer strings (ignoring build metadata).
// Returns 1 if a > b, -1 if a < b, 0 if equal.
func compareSemVer(a, b string) int {
	pa := parseSemVerParts(a)
	pb := parseSemVerParts(b)
	for i := 0; i < 3; i++ {
		if pa[i] > pb[i] {
			return 1
		}
		if pa[i] < pb[i] {
			return -1
		}
	}
	return 0
}

func parseSemVerParts(raw string) [3]int {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if idx := strings.IndexAny(s, "-+"); idx >= 0 {
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	var out [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		n, err := strconv.Atoi(parts[i])
		if err == nil && n >= 0 {
			out[i] = n
		}
	}
	return out
}
