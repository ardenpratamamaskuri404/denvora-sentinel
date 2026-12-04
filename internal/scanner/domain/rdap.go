// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
)

const (
	defaultRDAPBaseURL = "https://rdap.org/domain/"
	maxRDAPBodyBytes   = 1 << 20
)

// RDAPConfig configures optional RDAP endpoint and HTTP client overrides.
type RDAPConfig struct {
	BaseURL    string
	HTTPClient *http.Client
	Now        func() time.Time
}

type rdapResponse struct {
	LDHName string   `json:"ldhName"`
	Status  []string `json:"status"`
	Events  []struct {
		EventAction string `json:"eventAction"`
		EventDate   string `json:"eventDate"`
	} `json:"events"`
	Entities []struct {
		Roles      []string          `json:"roles"`
		VCardArray []json.RawMessage `json:"vcardArray"`
	} `json:"entities"`
}

// AnalyzeRDAP queries RDAP registration metadata to assess domain age and registrar transparency.
func AnalyzeRDAP(ctx context.Context, target Target, cfg RDAPConfig) (EngineResult, []findings.Finding) {
	start := time.Now()

	if ip := net.ParseIP(target.Host); ip != nil {
		return EngineResult{
			Name:       EngineRDAP,
			Status:     EngineSkipped,
			Summary:    "RDAP domain-age check skipped for raw IP target",
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}

	baseURL := strings.TrimSpace(cfg.BaseURL)
	if baseURL == "" {
		baseURL = defaultRDAPBaseURL
	}
	if !strings.HasSuffix(baseURL, "/") {
		baseURL += "/"
	}
	client := cfg.HTTPClient
	if client == nil {
		client = NewSafeHTTPClient(8*time.Second, false, 5)
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	regDomain := registrableApprox(strings.Split(target.Host, "."))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+regDomain, nil)
	if err != nil {
		return EngineResult{
			Name:       EngineRDAP,
			Status:     EngineUnavailable,
			Summary:    "Failed to construct RDAP request",
			Details:    []string{err.Error()},
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "denvora-sentinel/0.5")

	resp, err := client.Do(req)
	if err != nil {
		return EngineResult{
			Name:       EngineRDAP,
			Status:     EngineUnavailable,
			Summary:    "RDAP lookup unavailable",
			Details:    []string{err.Error()},
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return EngineResult{
			Name:       EngineRDAP,
			Status:     EngineUnavailable,
			Summary:    fmt.Sprintf("RDAP service returned HTTP %d", resp.StatusCode),
			Details:    []string{"queried_domain=" + regDomain},
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRDAPBodyBytes))
	if err != nil {
		return EngineResult{
			Name:       EngineRDAP,
			Status:     EngineUnavailable,
			Summary:    "Failed to read RDAP response",
			Details:    []string{err.Error()},
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}

	var parsed rdapResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return EngineResult{
			Name:       EngineRDAP,
			Status:     EngineUnavailable,
			Summary:    "RDAP response was not valid JSON",
			Details:    []string{err.Error()},
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}

	var details []string
	var regTime *time.Time
	var expTime *time.Time
	for _, ev := range parsed.Events {
		action := strings.ToLower(strings.TrimSpace(ev.EventAction))
		ts, ok := parseRDAPTime(ev.EventDate)
		if !ok {
			continue
		}
		switch action {
		case "registration":
			tCopy := ts
			regTime = &tCopy
		case "expiration":
			tCopy := ts
			expTime = &tCopy
		}
	}

	if registrar := extractRDAPRegistrar(parsed); registrar != "" {
		details = append(details, "Registrar: "+registrar)
	}
	if len(parsed.Status) > 0 {
		details = append(details, "Status: "+strings.Join(parsed.Status, ", "))
	}
	if expTime != nil {
		details = append(details, "Expires: "+expTime.UTC().Format(time.RFC3339))
	}

	if regTime == nil {
		return EngineResult{
			Name:       EngineRDAP,
			Status:     EngineUnavailable,
			Summary:    "RDAP record did not expose registration timestamp",
			Details:    details,
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}

	age := nowFn().UTC().Sub(regTime.UTC())
	ageDays := int(age.Hours() / 24)
	details = append([]string{fmt.Sprintf("Registered: %s (%d days old)", regTime.UTC().Format("2006-01-02"), ageDays)}, details...)

	var list []findings.Finding
	impact := 0
	status := EnginePass
	summary := fmt.Sprintf("Domain registered %d days ago (%s)", ageDays, regTime.UTC().Format("2006-01-02"))

	if ageDays < 30 {
		status = EngineFail
		impact = 30
		summary = fmt.Sprintf("Newly registered domain (%d days old)", ageDays)
		list = append(list, newDomainFinding(
			"DOM-RDAP-NEW-DOMAIN",
			target.Raw,
			"Domain was registered fewer than 30 days ago",
			fmt.Sprintf("Domain %q is only %d days old; newly registered domains account for a high share of phishing and throwaway campaigns.", regDomain, ageDays),
			findings.SeverityHigh,
			findings.ConfidenceHigh,
			fmt.Sprintf("registered=%s age_days=%d", regTime.UTC().Format("2006-01-02"), ageDays),
			"Treat newly registered domains requesting logins, payments, or downloads with high skepticism.",
		))
	} else if ageDays < 90 {
		status = EngineWarn
		impact = 15
		summary = fmt.Sprintf("Relatively young domain (%d days old)", ageDays)
		list = append(list, newDomainFinding(
			"DOM-RDAP-RECENT-DOMAIN",
			target.Raw,
			"Domain was registered fewer than 90 days ago",
			fmt.Sprintf("Domain %q is %d days old and lacks long-term reputation history.", regDomain, ageDays),
			findings.SeverityMedium,
			findings.ConfidenceMedium,
			fmt.Sprintf("registered=%s age_days=%d", regTime.UTC().Format("2006-01-02"), ageDays),
			"Verify business identity and TLS ownership before sharing credentials.",
		))
	}

	return EngineResult{
		Name:        EngineRDAP,
		Status:      status,
		ScoreImpact: impact,
		Summary:     summary,
		Details:     details,
		DurationMs:  time.Since(start).Milliseconds(),
	}, list
}

func parseRDAPTime(raw string) (time.Time, bool) {
	layouts := []string{
		time.RFC3339,
		time.RFC3339Nano,
		"2006-01-02T15:04:05Z",
		"2006-01-02",
	}
	trimmed := strings.TrimSpace(raw)
	for _, layout := range layouts {
		if ts, err := time.Parse(layout, trimmed); err == nil {
			return ts, true
		}
	}
	return time.Time{}, false
}

func extractRDAPRegistrar(resp rdapResponse) string {
	for _, ent := range resp.Entities {
		hasRegistrar := false
		for _, role := range ent.Roles {
			if strings.EqualFold(role, "registrar") {
				hasRegistrar = true
				break
			}
		}
		if !hasRegistrar || len(ent.VCardArray) < 2 {
			continue
		}
		var props [][]json.RawMessage
		if err := json.Unmarshal(ent.VCardArray[1], &props); err != nil {
			continue
		}
		for _, prop := range props {
			if len(prop) < 4 {
				continue
			}
			var key string
			if err := json.Unmarshal(prop[0], &key); err == nil && strings.EqualFold(key, "fn") {
				var name string
				if err := json.Unmarshal(prop[3], &name); err == nil && strings.TrimSpace(name) != "" {
					return strings.TrimSpace(name)
				}
			}
		}
	}
	return ""
}
