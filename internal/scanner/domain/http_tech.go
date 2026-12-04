// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
)

const maxHTTPBodyBytes = 256 * 1024 // 256 KiB cap per TM-09

var htmlGeneratorRe = regexp.MustCompile(`(?is)<meta\s+[^>]*name=["']generator["'][^>]*content=["']([^"']{1,80})["']`)

// HTTPConfig configures optional HTTP/tech probe settings.
type HTTPConfig struct {
	Timeout              time.Duration
	HTTPClient           *http.Client
	AllowLoopbackForTest bool
	MaxRedirects         int
}

// HTTPOutcome holds passive HTTP inspection results, redirect chain, and tech fingerprints.
type HTTPOutcome struct {
	HTTPResult    EngineResult
	TechResult    EngineResult
	Findings      []findings.Finding
	Tech          []TechSignature
	RedirectChain []string
	FinalURL      string
}

// AnalyzeHTTPAndTech performs a single bounded passive HTTP fetch (no JS execution)
// to inspect redirect chains, security headers, and passive technology clues.
func AnalyzeHTTPAndTech(ctx context.Context, target Target, cfg HTTPConfig) HTTPOutcome {
	start := time.Now()
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	maxRedirects := cfg.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = defaultMaxRedirects
	}

	var chain []string
	client := cfg.HTTPClient
	if client == nil {
		base := NewSafeHTTPClient(timeout, cfg.AllowLoopbackForTest, maxRedirects)
		origCheck := base.CheckRedirect
		cloned := *base
		cloned.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			chain = append(chain, req.URL.String())
			if origCheck != nil {
				return origCheck(req, via)
			}
			return nil
		}
		client = &cloned
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.ProbeURL, nil)
	if err != nil {
		return unavailableHTTPOutcome(target.ProbeURL, "Failed to construct HTTP probe request: "+err.Error(), start)
	}
	req.Header.Set("User-Agent", "denvora-sentinel/0.5 (passive security inspector)")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")

	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, ErrBlockedPrivateIP) || strings.Contains(err.Error(), "private, loopback") {
			f := newDomainFinding(
				"DOM-HTTP-SSRF-BLOCKED",
				target.Raw,
				"HTTP probe blocked: target or redirect resolved to private/internal IP",
				"Outbound inspection aborted because the target or one of its redirects resolved to a loopback, RFC1918, or metadata IP.",
				findings.SeverityHigh,
				findings.ConfidenceHigh,
				err.Error(),
				"Do not follow links or redirects targeting internal network ranges.",
			)
			return HTTPOutcome{
				HTTPResult: EngineResult{
					Name:        EngineHTTP,
					Status:      EngineFail,
					ScoreImpact: 35,
					Summary:     "HTTP probe blocked by SSRF guard",
					Details:     []string{err.Error()},
					DurationMs:  time.Since(start).Milliseconds(),
				},
				TechResult: EngineResult{
					Name:       EngineTech,
					Status:     EngineUnavailable,
					Summary:    "Tech fingerprint skipped (HTTP probe blocked)",
					DurationMs: time.Since(start).Milliseconds(),
				},
				Findings:      []findings.Finding{f},
				RedirectChain: chain,
			}
		}
		return unavailableHTTPOutcome(target.ProbeURL, "HTTP probe unavailable: "+err.Error(), start)
	}
	defer func() { _ = resp.Body.Close() }()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBodyBytes))
	bodyStr := string(bodyBytes)
	finalURL := resp.Request.URL.String()

	var list []findings.Finding
	var httpDetails []string
	impact := 0

	httpDetails = append(httpDetails, fmt.Sprintf("Status: HTTP %d", resp.StatusCode))
	if finalURL != "" && finalURL != target.ProbeURL {
		httpDetails = append(httpDetails, "Final URL: "+finalURL)
	}
	if len(chain) > 0 {
		httpDetails = append(httpDetails, fmt.Sprintf("Redirects (%d): %s", len(chain), strings.Join(chain, " -> ")))
	}

	// Check HTTPS -> HTTP downgrade redirect.
	if target.Scheme == "https" && strings.HasPrefix(strings.ToLower(finalURL), "http://") {
		impact += 25
		list = append(list, newDomainFinding(
			"DOM-HTTP-HTTPS-DOWNGRADE",
			target.Raw,
			"HTTPS target redirects down to unencrypted HTTP",
			"Redirecting from HTTPS back to cleartext HTTP strips transport encryption and exposes sessions.",
			findings.SeverityHigh,
			findings.ConfidenceHigh,
			"final_url="+finalURL,
			"Ensure all redirects stay on HTTPS.",
		))
	}

	// Check passive security headers.
	headers := resp.Header
	missingHeaders := make([]string, 0, 4)
	if strings.HasPrefix(strings.ToLower(finalURL), "https://") && headers.Get("Strict-Transport-Security") == "" {
		missingHeaders = append(missingHeaders, "Strict-Transport-Security")
	}
	if headers.Get("Content-Security-Policy") == "" {
		missingHeaders = append(missingHeaders, "Content-Security-Policy")
	}
	if headers.Get("X-Frame-Options") == "" {
		missingHeaders = append(missingHeaders, "X-Frame-Options")
	}
	if headers.Get("X-Content-Type-Options") == "" {
		missingHeaders = append(missingHeaders, "X-Content-Type-Options")
	}

	if len(missingHeaders) >= 3 {
		impact += 10
		httpDetails = append(httpDetails, "Missing security headers: "+strings.Join(missingHeaders, ", "))
		list = append(list, newDomainFinding(
			"DOM-HTTP-MISSING-SEC-HEADERS",
			target.Raw,
			"Multiple HTTP security hardening headers are absent",
			"Response lacks core browser defensive headers such as Content-Security-Policy, HSTS, X-Frame-Options, or X-Content-Type-Options.",
			findings.SeverityLow,
			findings.ConfidenceHigh,
			"missing="+strings.Join(missingHeaders, ","),
			"Add HSTS, CSP, X-Frame-Options, and X-Content-Type-Options headers on web responses.",
		))
	} else if len(missingHeaders) > 0 {
		httpDetails = append(httpDetails, "Missing optional security headers: "+strings.Join(missingHeaders, ", "))
	} else {
		httpDetails = append(httpDetails, "Core HTTP security headers present")
	}

	if strings.TrimSpace(headers.Get("Access-Control-Allow-Origin")) == "*" && headers.Get("Access-Control-Allow-Credentials") == "true" {
		impact += 15
		list = append(list, newDomainFinding(
			"DOM-HTTP-PERMISSIVE-CORS",
			target.Raw,
			"Overly permissive CORS configuration detected",
			"Wildcard Access-Control-Allow-Origin paired with Allow-Credentials allows arbitrary cross-origin data exposure.",
			findings.SeverityMedium,
			findings.ConfidenceHigh,
			"acao=* credentials=true",
			"Restrict Access-Control-Allow-Origin to trusted origins.",
		))
	}

	httpStatus := EnginePass
	httpSummary := fmt.Sprintf("HTTP %d inspected safely (no severe HTTP header risks)", resp.StatusCode)
	if impact >= 25 {
		httpStatus = EngineFail
		httpSummary = fmt.Sprintf("HTTP %d flagged %d high-impact HTTP issue(s)", resp.StatusCode, len(list))
	} else if len(list) > 0 {
		httpStatus = EngineWarn
		httpSummary = fmt.Sprintf("HTTP %d returned %d hardening notice(s)", resp.StatusCode, len(list))
	}

	tech := fingerprintHTTPTech(headers, bodyStr)
	techDetails := make([]string, 0, len(tech))
	for _, t := range tech {
		techDetails = append(techDetails, fmt.Sprintf("%s [%s] (%s)", t.Name, t.Category, t.Evidence))
	}
	techSummary := "No explicit server or framework fingerprint exposed"
	if len(tech) > 0 {
		techSummary = fmt.Sprintf("Detected %d passive technology clue(s)", len(tech))
	}

	elapsed := time.Since(start).Milliseconds()
	return HTTPOutcome{
		HTTPResult: EngineResult{
			Name:        EngineHTTP,
			Status:      httpStatus,
			ScoreImpact: impact,
			Summary:     httpSummary,
			Details:     httpDetails,
			DurationMs:  elapsed,
		},
		TechResult: EngineResult{
			Name:       EngineTech,
			Status:     EnginePass,
			Summary:    techSummary,
			Details:    techDetails,
			DurationMs: elapsed,
		},
		Findings:      list,
		Tech:          tech,
		RedirectChain: chain,
		FinalURL:      finalURL,
	}
}

func unavailableHTTPOutcome(probeURL, msg string, start time.Time) HTTPOutcome {
	elapsed := time.Since(start).Milliseconds()
	return HTTPOutcome{
		HTTPResult: EngineResult{
			Name:       EngineHTTP,
			Status:     EngineUnavailable,
			Summary:    "HTTP probe unavailable",
			Details:    []string{msg, "probe_url=" + probeURL},
			DurationMs: elapsed,
		},
		TechResult: EngineResult{
			Name:       EngineTech,
			Status:     EngineUnavailable,
			Summary:    "Technology fingerprinting unavailable (HTTP unreachable)",
			DurationMs: elapsed,
		},
	}
}

func fingerprintHTTPTech(headers http.Header, body string) []TechSignature {
	seen := make(map[string]bool)
	var out []TechSignature
	add := func(name, category, evidence, conf string) {
		if seen[name] {
			return
		}
		seen[name] = true
		out = append(out, TechSignature{
			Name:       name,
			Category:   category,
			Evidence:   evidence,
			Confidence: conf,
		})
	}

	server := strings.ToLower(headers.Get("Server"))
	powered := strings.ToLower(headers.Get("X-Powered-By"))
	via := strings.ToLower(headers.Get("Via"))
	cookies := strings.ToLower(strings.Join(headers.Values("Set-Cookie"), "; "))
	lowerBody := strings.ToLower(body)

	headerChecks := []struct {
		haystack string
		substr   string
		name     string
		cat      string
		evidence string
	}{
		{server, "cloudflare", "Cloudflare", "CDN / WAF", "Server: cloudflare"},
		{server, "nginx", "Nginx", "Web Server", "Server: nginx"},
		{server, "apache", "Apache HTTP Server", "Web Server", "Server: apache"},
		{server, "caddy", "Caddy", "Web Server", "Server: caddy"},
		{server, "litespeed", "LiteSpeed", "Web Server", "Server: litespeed"},
		{server, "microsoft-iis", "Microsoft IIS", "Web Server", "Server: microsoft-iis"},
		{server, "vercel", "Vercel Edge", "Hosting / Edge", "Server: vercel"},
		{server, "netlify", "Netlify Edge", "Hosting / Edge", "Server: netlify"},
		{via, "cloudfront", "AWS CloudFront", "CDN", "Via: CloudFront"},
		{powered, "express", "Express.js", "Backend Framework", "X-Powered-By: Express"},
		{powered, "next.js", "Next.js", "Frontend / Fullstack Framework", "X-Powered-By: Next.js"},
		{powered, "php", "PHP", "Runtime", "X-Powered-By: PHP"},
		{powered, "asp.net", "ASP.NET", "Backend Framework", "X-Powered-By: ASP.NET"},
	}

	for _, c := range headerChecks {
		if c.haystack != "" && strings.Contains(c.haystack, c.substr) {
			add(c.name, c.cat, c.evidence, "high")
		}
	}

	if headers.Get("CF-Ray") != "" {
		add("Cloudflare", "CDN / WAF", "Header: CF-Ray", "high")
	}
	if headers.Get("X-Vercel-Id") != "" {
		add("Vercel Edge", "Hosting / Edge", "Header: X-Vercel-Id", "high")
	}
	if headers.Get("X-Amz-Cf-Id") != "" {
		add("AWS CloudFront", "CDN", "Header: X-Amz-Cf-Id", "high")
	}
	if headers.Get("X-NF-Request-ID") != "" {
		add("Netlify Edge", "Hosting / Edge", "Header: X-NF-Request-ID", "high")
	}

	if strings.Contains(cookies, "laravel_session") {
		add("Laravel", "Backend Framework", "Cookie: laravel_session", "high")
	}
	if strings.Contains(cookies, "csrftoken") {
		add("Django", "Backend Framework", "Cookie: csrftoken", "medium")
	}
	if strings.Contains(cookies, "phpsessid") {
		add("PHP", "Runtime", "Cookie: PHPSESSID", "high")
	}

	if match := htmlGeneratorRe.FindStringSubmatch(body); len(match) == 2 {
		gen := strings.TrimSpace(match[1])
		add(gen, "CMS / Generator", "meta[name=generator]: "+gen, "high")
	}
	if strings.Contains(lowerBody, "/_next/static/") || strings.Contains(lowerBody, "__next_data__") {
		add("Next.js", "Frontend / Fullstack Framework", "HTML marker: _next/static / __NEXT_DATA__", "high")
	}
	if strings.Contains(lowerBody, "/_nuxt/") {
		add("Nuxt", "Frontend / Fullstack Framework", "HTML marker: _nuxt/", "high")
	}
	if strings.Contains(lowerBody, "wp-content/") || strings.Contains(lowerBody, "wp-includes/") {
		add("WordPress", "CMS", "HTML marker: wp-content/", "high")
	}

	return out
}
