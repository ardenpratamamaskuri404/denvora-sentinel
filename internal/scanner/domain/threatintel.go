// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/tui/styles"
)

const defaultThreatIntelEndpoint = "https://urlhaus-api.abuse.ch/v1/host/"

// ThreatIntelConfig configures passive reputation / IOC lookups.
type ThreatIntelConfig struct {
	HTTPClient *http.Client
	Endpoint   string
}

type urlhausHostResponse struct {
	QueryStatus      string `json:"query_status"`
	URLHausReference string `json:"urlhaus_reference"`
	URLs             []struct {
		URLStatus string `json:"url_status"`
		Threat    string `json:"threat"`
	} `json:"urls"`
}

// AnalyzeThreatIntel queries a passive IOC/reputation feed for target.Host
// without sending secrets or mutating state, degrading gracefully if unavailable.
func AnalyzeThreatIntel(ctx context.Context, target Target, cfg ThreatIntelConfig) (EngineResult, []findings.Finding) {
	start := time.Now()
	client := cfg.HTTPClient
	if client == nil {
		client = NewSafeHTTPClient(6*time.Second, false, defaultMaxRedirects)
	}
	endpoint := strings.TrimSpace(cfg.Endpoint)
	if endpoint == "" {
		if envURL := strings.TrimSpace(os.Getenv("DVS_THREAT_INTEL_URL")); envURL != "" {
			endpoint = envURL
		} else {
			endpoint = defaultThreatIntelEndpoint
		}
	}

	parsedEndpoint, parseErr := url.Parse(endpoint)
	if parseErr != nil || (parsedEndpoint.Scheme != "https" && parsedEndpoint.Scheme != "http") || parsedEndpoint.Host == "" {
		return EngineResult{
			Name:       EngineThreatIntel,
			Status:     EngineUnavailable,
			Summary:    "Invalid Threat-Intel endpoint URL configuration",
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}

	form := url.Values{}
	form.Set("host", target.Host)
	// #nosec G704 -- endpoint scheme/host validated above and network requests use NewSafeHTTPClient SSRF dialer.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, parsedEndpoint.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return EngineResult{
			Name:       EngineThreatIntel,
			Status:     EngineUnavailable,
			Summary:    fmt.Sprintf("Threat-Intel request build error: %v", err),
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "denvora-sentinel/1.5 passive-inspector")

	// #nosec G704 -- client enforces SSRF public-IP validation via NewSafeHTTPClient.
	resp, err := client.Do(req)
	if err != nil {
		return EngineResult{
			Name:       EngineThreatIntel,
			Status:     EngineUnavailable,
			Summary:    "Threat-Intel feed unreachable or blocked by network policy",
			Details:    []string{styles.SanitizeText(err.Error())},
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return EngineResult{
			Name:       EngineThreatIntel,
			Status:     EngineUnavailable,
			Summary:    fmt.Sprintf("Threat-Intel feed returned HTTP %d", resp.StatusCode),
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return EngineResult{
			Name:       EngineThreatIntel,
			Status:     EngineUnavailable,
			Summary:    "Failed reading Threat-Intel feed response",
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}

	var parsed urlhausHostResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return EngineResult{
			Name:       EngineThreatIntel,
			Status:     EngineUnavailable,
			Summary:    "Invalid JSON returned by Threat-Intel feed",
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}

	switch strings.ToLower(strings.TrimSpace(parsed.QueryStatus)) {
	case "ok":
		onlineCount := 0
		for _, u := range parsed.URLs {
			if strings.EqualFold(u.URLStatus, "online") {
				onlineCount++
			}
		}
		summary := fmt.Sprintf("Host matched Threat-Intel IOC database (%d tracked URLs, %d online)", len(parsed.URLs), onlineCount)
		evidence := fmt.Sprintf("host=%s tracked_urls=%d online=%d ref=%s",
			target.Host, len(parsed.URLs), onlineCount, styles.SanitizeText(parsed.URLHausReference))
		sev := findings.SeverityHigh
		impact := 45
		if onlineCount > 0 {
			sev = findings.SeverityCritical
			impact = 60
		}
		finding := findings.Finding{
			ID:          findings.NewID("DOM-INTEL-001", target.Raw, 1, evidence),
			RuleID:      "DOM-INTEL-001",
			Module:      "domain",
			Title:       "Host Listed in Passive Threat-Intel IOC Feed",
			Description: "Passive reputation lookup found malicious distribution or abuse records associated with this hostname.",
			Severity:    sev,
			Confidence:  findings.ConfidenceHigh,
			Path:        target.Raw,
			Line:        1,
			Evidence:    evidence,
			Remediation: "Avoid trusting or interacting with this host until incident-response teams verify takedown and clean reputation.",
			References:  []string{"URLhaus", "CWE-94"},
		}
		return EngineResult{
			Name:        EngineThreatIntel,
			Status:      EngineFail,
			ScoreImpact: impact,
			Summary:     summary,
			Details:     []string{evidence},
			DurationMs:  time.Since(start).Milliseconds(),
		}, []findings.Finding{finding}
	case "no_results":
		return EngineResult{
			Name:       EngineThreatIntel,
			Status:     EnginePass,
			Summary:    "No Threat-Intel IOC hits recorded for host",
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	default:
		return EngineResult{
			Name:       EngineThreatIntel,
			Status:     EngineUnavailable,
			Summary:    fmt.Sprintf("Threat-Intel query returned status %q", styles.SanitizeText(parsed.QueryStatus)),
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}
}
