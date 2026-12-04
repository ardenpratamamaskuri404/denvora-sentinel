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

const (
	defaultCloudflareDoHEndpoint = "https://security.cloudflare-dns.com/dns-query"
	defaultURLhausEndpoint       = "https://urlhaus-api.abuse.ch/v1/host/"
)

// ThreatIntelConfig configures passive reputation, DoH malware blocking, and IOC lookups.
type ThreatIntelConfig struct {
	HTTPClient     *http.Client
	Endpoint       string
	DoHEndpoint    string
	URLhausAuthKey string
}

type dohResponse struct {
	Status int `json:"Status"`
	Answer []struct {
		Name string `json:"name"`
		Type int    `json:"type"`
		Data string `json:"data"`
	} `json:"Answer"`
	Comment []string `json:"Comment"`
}

type urlhausHostResponse struct {
	QueryStatus      string `json:"query_status"`
	URLHausReference string `json:"urlhaus_reference"`
	URLs             []struct {
		URLStatus string `json:"url_status"`
		Threat    string `json:"threat"`
	} `json:"urls"`
}

// AnalyzeThreatIntel queries keyless Cloudflare Malware & Phishing DoH (1.1.1.2)
// and optional authenticated URLhaus IOC feeds cleanly without executing payloads.
func AnalyzeThreatIntel(ctx context.Context, target Target, cfg ThreatIntelConfig) (EngineResult, []findings.Finding) {
	start := time.Now()
	client := cfg.HTTPClient
	if client == nil {
		client = NewSafeHTTPClient(6*time.Second, false, defaultMaxRedirects)
	}

	var details []string
	var list []findings.Finding
	maxImpact := 0
	anyChecked := false
	var lastUnavailableReason string

	// 1. Keyless Cloudflare Security DoH malware/phishing check (runs when not overridden purely for URLhaus tests).
	dohEndpoint := strings.TrimSpace(cfg.DoHEndpoint)
	if dohEndpoint == "" {
		dohEndpoint = strings.TrimSpace(os.Getenv("DVS_THREAT_INTEL_DOH_URL"))
	}
	if dohEndpoint == "" && strings.TrimSpace(cfg.Endpoint) == "" {
		dohEndpoint = defaultCloudflareDoHEndpoint
	}
	if dohEndpoint != "" {
		blocked, dohDetails, dohErr := queryCloudflareSecurityDoH(ctx, client, dohEndpoint, target.Host)
		if dohErr != nil {
			lastUnavailableReason = dohErr.Error()
			details = append(details, "Cloudflare Security DoH: "+dohErr.Error())
		} else {
			anyChecked = true
			details = append(details, dohDetails...)
			if blocked {
				maxImpact = 60
				ev := strings.Join(dohDetails, "; ")
				list = append(list, findings.Finding{
					ID:          findings.NewID("DOM-INTEL-001", target.Raw, 1, ev),
					RuleID:      "DOM-INTEL-001",
					Module:      "domain",
					Title:       "Domain Blocked by Threat-Intel Malware/Phishing DNS",
					Description: "Cloudflare Security DNS (1.1.1.2) classified and sinkholed this domain as malware, phishing, or malicious infrastructure.",
					Severity:    findings.SeverityCritical,
					Confidence:  findings.ConfidenceHigh,
					Path:        target.Raw,
					Line:        1,
					Evidence:    ev,
					Remediation: "Do not open links or download files from this domain; verify incident indicators with your SOC/IRT.",
					References:  []string{"Cloudflare Security DNS", "CWE-94"},
				})
			}
		}
	}

	// 2. Optional URLhaus / custom IOC endpoint (only queried when explicitly configured or Auth-Key is set).
	iocEndpoint := strings.TrimSpace(cfg.Endpoint)
	if iocEndpoint == "" {
		iocEndpoint = strings.TrimSpace(os.Getenv("DVS_THREAT_INTEL_URL"))
	}
	authKey := strings.TrimSpace(cfg.URLhausAuthKey)
	if authKey == "" {
		authKey = strings.TrimSpace(os.Getenv("DVS_URLHAUS_AUTH_KEY"))
	}
	if iocEndpoint == "" && authKey != "" {
		iocEndpoint = defaultURLhausEndpoint
	}
	if iocEndpoint != "" {
		uhFinding, uhDetails, uhErr := queryURLhausHost(ctx, client, iocEndpoint, authKey, target)
		if uhErr != nil {
			lastUnavailableReason = uhErr.Error()
			details = append(details, "URLhaus IOC: "+uhErr.Error())
		} else {
			anyChecked = true
			details = append(details, uhDetails...)
			if uhFinding != nil {
				list = append(list, *uhFinding)
				if uhFinding.Severity == findings.SeverityCritical && maxImpact < 60 {
					maxImpact = 60
				} else if maxImpact < 45 {
					maxImpact = 45
				}
			}
		}
	}

	if len(list) > 0 {
		return EngineResult{
			Name:        EngineThreatIntel,
			Status:      EngineFail,
			ScoreImpact: maxImpact,
			Summary:     fmt.Sprintf("Flagged by Threat-Intel feed (%d indicator hit(s))", len(list)),
			Details:     details,
			DurationMs:  time.Since(start).Milliseconds(),
		}, list
	}
	if !anyChecked {
		summary := "Threat-Intel feed unreachable or blocked by network policy"
		if lastUnavailableReason != "" {
			summary = lastUnavailableReason
		}
		return EngineResult{
			Name:       EngineThreatIntel,
			Status:     EngineUnavailable,
			Summary:    summary,
			Details:    details,
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}

	return EngineResult{
		Name:       EngineThreatIntel,
		Status:     EnginePass,
		Summary:    "Clean across active Threat-Intel feeds (no malware or phishing block)",
		Details:    details,
		DurationMs: time.Since(start).Milliseconds(),
	}, nil
}

func queryCloudflareSecurityDoH(ctx context.Context, client *http.Client, endpoint, host string) (bool, []string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return false, nil, fmt.Errorf("invalid Threat-Intel DoH endpoint")
	}
	q := u.Query()
	q.Set("name", host)
	q.Set("type", "A")
	u.RawQuery = q.Encode()

	// #nosec G704 -- endpoint scheme/host validated above and client uses NewSafeHTTPClient SSRF dialer.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return false, nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	req.Header.Set("User-Agent", "denvora-sentinel/1.5 passive-inspector")

	// #nosec G704 -- client enforces SSRF public-IP validation via NewSafeHTTPClient.
	resp, err := client.Do(req)
	if err != nil {
		return false, nil, fmt.Errorf("DoH probe unreachable: %s", styles.SanitizeText(err.Error()))
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, nil, fmt.Errorf("DoH probe returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return false, nil, err
	}
	var parsed dohResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return false, nil, fmt.Errorf("invalid Threat-Intel DoH JSON")
	}

	blocked := false
	var answers []string
	for _, ans := range parsed.Answer {
		d := strings.TrimSpace(ans.Data)
		if d != "" {
			answers = append(answers, d)
		}
		if ans.Type == 1 && (d == "0.0.0.0" || d == "127.0.0.1") {
			blocked = true
		}
		if ans.Type == 28 && (d == "::" || d == "::1") {
			blocked = true
		}
	}
	for _, c := range parsed.Comment {
		lower := strings.ToLower(c)
		if strings.Contains(lower, "censored") || strings.Contains(lower, "blocked") ||
			strings.Contains(lower, "malware") || strings.Contains(lower, "phishing") ||
			strings.Contains(lower, "ede(16)") || strings.Contains(lower, "ede(17)") {
			blocked = true
		}
	}

	details := []string{
		fmt.Sprintf("Provider: Cloudflare Security DoH (1.1.1.2 malware/phishing filter), Status=%d", parsed.Status),
	}
	if len(answers) > 0 {
		details = append(details, "DoH Answers: "+styles.SanitizeText(strings.Join(answers, ", ")))
	}
	if len(parsed.Comment) > 0 {
		details = append(details, "DoH Notice: "+styles.SanitizeText(strings.Join(parsed.Comment, "; ")))
	}
	return blocked, details, nil
}

func queryURLhausHost(ctx context.Context, client *http.Client, endpoint, authKey string, target Target) (*findings.Finding, []string, error) {
	parsedEndpoint, parseErr := url.Parse(endpoint)
	if parseErr != nil || (parsedEndpoint.Scheme != "https" && parsedEndpoint.Scheme != "http") || parsedEndpoint.Host == "" {
		return nil, nil, fmt.Errorf("invalid URLhaus endpoint configuration")
	}

	form := url.Values{}
	form.Set("host", target.Host)
	// #nosec G704 -- endpoint scheme/host validated above and network requests use NewSafeHTTPClient SSRF dialer.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, parsedEndpoint.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "denvora-sentinel/1.5 passive-inspector")
	if authKey != "" {
		req.Header.Set("Auth-Key", authKey)
	}

	// #nosec G704 -- client enforces SSRF public-IP validation via NewSafeHTTPClient.
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("unreachable (%s)", styles.SanitizeText(err.Error()))
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, nil, fmt.Errorf("returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return nil, nil, err
	}
	var parsed urlhausHostResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, nil, fmt.Errorf("invalid JSON response")
	}

	switch strings.ToLower(strings.TrimSpace(parsed.QueryStatus)) {
	case "ok":
		onlineCount := 0
		for _, u := range parsed.URLs {
			if strings.EqualFold(u.URLStatus, "online") {
				onlineCount++
			}
		}
		evidence := fmt.Sprintf("host=%s tracked_urls=%d online=%d ref=%s",
			target.Host, len(parsed.URLs), onlineCount, styles.SanitizeText(parsed.URLHausReference))
		sev := findings.SeverityHigh
		if onlineCount > 0 {
			sev = findings.SeverityCritical
		}
		f := findings.Finding{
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
		return &f, []string{"URLhaus: matched IOC records (" + evidence + ")"}, nil
	case "no_results":
		return nil, []string{"URLhaus: 0 IOC records for host"}, nil
	default:
		return nil, nil, fmt.Errorf("status %q", styles.SanitizeText(parsed.QueryStatus))
	}
}
