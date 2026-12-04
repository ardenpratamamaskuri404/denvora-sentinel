// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	rulesassets "github.com/ardenpratamamaskuri404/denvora-sentinel/rules"
	"gopkg.in/yaml.v3"
)

const (
	defaultOSVBaseURL    = "https://api.osv.dev"
	maxAdvisoryRespBytes = 4 << 20
	defaultHTTPTimeout   = 15 * time.Second
)

// Advisory describes a single published package vulnerability record.
type Advisory struct {
	ID            string            `yaml:"id"`
	Ecosystem     string            `yaml:"ecosystem"`
	Package       string            `yaml:"package"`
	AffectedBelow string            `yaml:"affected_below"`
	FixedVersion  string            `yaml:"fixed_version"`
	Severity      findings.Severity `yaml:"severity"`
	Title         string            `yaml:"title"`
	Summary       string            `yaml:"summary"`
	Reference     string            `yaml:"reference"`
}

type advisorySnapshot struct {
	Source     string     `yaml:"source"`
	UpdatedAt  string     `yaml:"updated_at"`
	Advisories []Advisory `yaml:"advisories"`
}

// DepMatch pairs a parsed dependency with its matched vulnerability advisory.
type DepMatch struct {
	Dependency Dependency
	Advisory   Advisory
}

// LookupOutcome explicitly distinguishes live OSV checks from offline or unavailable data.
type LookupOutcome struct {
	Matches           []DepMatch
	Source            string
	Freshness         string
	LiveDataAvailable bool
	UnavailableReason string
}

// AdvisoryClient resolves vulnerability advisories for parsed dependencies.
type AdvisoryClient struct {
	OSVBaseURL string
	HTTPClient *http.Client
	Snapshot   advisorySnapshot
}

// NewAdvisoryClient builds an AdvisoryClient backed by OSV.dev and Sentinel's embedded offline snapshot.
func NewAdvisoryClient() (*AdvisoryClient, error) {
	var snap advisorySnapshot
	if err := yaml.Unmarshal(rulesassets.AdvisoriesYAML, &snap); err != nil {
		return nil, fmt.Errorf("parse offline advisories snapshot: %w", err)
	}
	return &AdvisoryClient{
		OSVBaseURL: defaultOSVBaseURL,
		HTTPClient: &http.Client{Timeout: defaultHTTPTimeout},
		Snapshot:   snap,
	}, nil
}

// Lookup checks dependencies against OSV.dev when online, or Sentinel's embedded
// snapshot when --offline is enabled (never pretending offline data is exhaustive).
func (c *AdvisoryClient) Lookup(ctx context.Context, list []Dependency, offline bool) LookupOutcome {
	if len(list) == 0 {
		if offline {
			return LookupOutcome{
				Source:            c.Snapshot.Source,
				Freshness:         c.Snapshot.UpdatedAt,
				LiveDataAvailable: false,
				UnavailableReason: "offline mode enabled (no dependencies parsed)",
			}
		}
		return LookupOutcome{
			Source:            "osv.dev",
			Freshness:         time.Now().UTC().Format(time.RFC3339),
			LiveDataAvailable: true,
		}
	}

	if offline {
		return LookupOutcome{
			Matches:           c.lookupSnapshot(list),
			Source:            c.Snapshot.Source,
			Freshness:         c.Snapshot.UpdatedAt,
			LiveDataAvailable: false,
			UnavailableReason: "offline mode enabled (--offline); results reflect built-in snapshot only",
		}
	}

	matches, err := c.lookupOSV(ctx, list)
	if err != nil {
		return LookupOutcome{
			Matches:           c.lookupSnapshot(list),
			Source:            c.Snapshot.Source,
			Freshness:         c.Snapshot.UpdatedAt,
			LiveDataAvailable: false,
			UnavailableReason: fmt.Sprintf("live OSV lookup unavailable (%v); fell back to built-in offline snapshot", err),
		}
	}

	return LookupOutcome{
		Matches:           matches,
		Source:            "osv.dev",
		Freshness:         time.Now().UTC().Format(time.RFC3339),
		LiveDataAvailable: true,
	}
}

func (c *AdvisoryClient) lookupSnapshot(list []Dependency) []DepMatch {
	var out []DepMatch
	for _, dep := range list {
		for _, adv := range c.Snapshot.Advisories {
			if !strings.EqualFold(dep.Ecosystem, adv.Ecosystem) {
				continue
			}
			if !strings.EqualFold(dep.Name, adv.Package) {
				continue
			}
			if compareVersions(dep.Version, adv.AffectedBelow) < 0 {
				out = append(out, DepMatch{Dependency: dep, Advisory: adv})
			}
		}
	}
	return out
}

type osvBatchRequest struct {
	Queries []osvQuery `json:"queries"`
}

type osvQuery struct {
	Version string     `json:"version"`
	Package osvPackage `json:"package"`
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvBatchResponse struct {
	Results []struct {
		Vulns []struct {
			ID string `json:"id"`
		} `json:"vulns"`
	} `json:"results"`
}

type osvVulnDetail struct {
	ID         string `json:"id"`
	Summary    string `json:"summary"`
	Details    string `json:"details"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

func (c *AdvisoryClient) lookupOSV(ctx context.Context, list []Dependency) ([]DepMatch, error) {
	baseURL := strings.TrimRight(c.OSVBaseURL, "/")
	if baseURL == "" {
		baseURL = defaultOSVBaseURL
	}
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}

	reqBody := osvBatchRequest{Queries: make([]osvQuery, len(list))}
	for i, d := range list {
		reqBody.Queries[i] = osvQuery{
			Version: d.Version,
			Package: osvPackage{Name: d.Name, Ecosystem: d.Ecosystem},
		}
	}
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/querybatch", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "denvora-sentinel/0.4")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OSV querybatch HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAdvisoryRespBytes))
	if err != nil {
		return nil, err
	}

	var batchResp osvBatchResponse
	if err := json.Unmarshal(body, &batchResp); err != nil {
		return nil, fmt.Errorf("decode OSV batch response: %w", err)
	}

	detailsCache := make(map[string]Advisory)
	var matches []DepMatch

	for i, r := range batchResp.Results {
		if i >= len(list) {
			break
		}
		dep := list[i]
		for _, v := range r.Vulns {
			if v.ID == "" {
				continue
			}
			adv, cached := detailsCache[v.ID]
			if !cached {
				fetched, fetchErr := c.fetchOSVVuln(ctx, client, baseURL, v.ID, dep)
				if fetchErr != nil {
					fetched = Advisory{
						ID:        v.ID,
						Ecosystem: dep.Ecosystem,
						Package:   dep.Name,
						Severity:  findings.SeverityMedium,
						Title:     fmt.Sprintf("Advisory %s for %s", v.ID, dep.Name),
						Summary:   "Matched published OSV advisory (detailed metadata unavailable).",
						Reference: "https://osv.dev/vulnerability/" + v.ID,
					}
				}
				adv = fetched
				detailsCache[v.ID] = adv
			}
			matches = append(matches, DepMatch{Dependency: dep, Advisory: adv})
		}
	}
	return matches, nil
}

func (c *AdvisoryClient) fetchOSVVuln(ctx context.Context, client *http.Client, baseURL, id string, dep Dependency) (Advisory, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v1/vulns/"+id, nil)
	if err != nil {
		return Advisory{}, err
	}
	req.Header.Set("User-Agent", "denvora-sentinel/0.4")

	resp, err := client.Do(req)
	if err != nil {
		return Advisory{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return Advisory{}, fmt.Errorf("OSV vuln %s HTTP %d", id, resp.StatusCode)
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAdvisoryRespBytes))
	if err != nil {
		return Advisory{}, err
	}
	var detail osvVulnDetail
	if err := json.Unmarshal(raw, &detail); err != nil {
		return Advisory{}, err
	}

	fixed := ""
	for _, aff := range detail.Affected {
		for _, rg := range aff.Ranges {
			for _, ev := range rg.Events {
				if ev.Fixed != "" {
					fixed = ev.Fixed
					break
				}
			}
		}
	}

	ref := "https://osv.dev/vulnerability/" + id
	if len(detail.References) > 0 && detail.References[0].URL != "" {
		ref = detail.References[0].URL
	}

	sev := mapOSVSeverity(detail.DatabaseSpecific.Severity)
	title := strings.TrimSpace(detail.Summary)
	if title == "" {
		title = fmt.Sprintf("Advisory %s in %s", id, dep.Name)
	}
	summary := strings.TrimSpace(detail.Details)
	if summary == "" {
		summary = title
	}
	if len(summary) > 240 {
		summary = summary[:237] + "..."
	}

	return Advisory{
		ID:           id,
		Ecosystem:    dep.Ecosystem,
		Package:      dep.Name,
		FixedVersion: fixed,
		Severity:     sev,
		Title:        title,
		Summary:      summary,
		Reference:    ref,
	}, nil
}

func mapOSVSeverity(raw string) findings.Severity {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return findings.SeverityCritical
	case "high":
		return findings.SeverityHigh
	case "moderate", "medium":
		return findings.SeverityMedium
	case "low":
		return findings.SeverityLow
	default:
		return findings.SeverityMedium
	}
}

// compareVersions performs lightweight numeric dot-version comparison (e.g. 1.26.4 vs 1.26.5).
func compareVersions(a, b string) int {
	pa := splitVersionParts(a)
	pb := splitVersionParts(b)
	n := max(len(pa), len(pb))
	for i := 0; i < n; i++ {
		var va, vb int
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}
	return 0
}

func splitVersionParts(v string) []int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if dash := strings.IndexAny(v, "-+"); dash >= 0 {
		v = v[:dash]
	}
	segs := strings.Split(v, ".")
	out := make([]int, 0, len(segs))
	for _, s := range segs {
		n, err := strconv.Atoi(s)
		if err != nil {
			n = 0
		}
		out = append(out, n)
	}
	return out
}
