// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package domain implements passive, multi-engine domain and URL safety
// inspection across lexical heuristics, DNS/mail posture, RDAP domain age,
// TLS certificates, HTTP security headers/redirects, and technology clues.
package domain

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// TargetKind identifies whether the user invoked domain or URL inspection.
type TargetKind string

// Supported inspection target kinds.
const (
	KindDomain TargetKind = "domain"
	KindURL    TargetKind = "url"
)

// Verdict classifies overall passive domain/URL safety.
type Verdict string

// Supported overall verdicts.
const (
	VerdictSafe    Verdict = "SAFE"
	VerdictCaution Verdict = "CAUTION"
	VerdictRisky   Verdict = "RISKY"
)

// EngineName identifies a passive domain/URL inspection engine.
type EngineName string

// Supported passive engine identifiers.
const (
	EngineLexical     EngineName = "lexical"
	EngineDNS         EngineName = "dns"
	EngineRDAP        EngineName = "rdap"
	EngineTLS         EngineName = "tls"
	EngineHTTP        EngineName = "http"
	EngineTech        EngineName = "tech"
	EngineThreatIntel EngineName = "threatintel"
)

// AllEngines returns the ordered list of all supported inspection engines.
func AllEngines() []EngineName {
	return []EngineName{
		EngineLexical,
		EngineDNS,
		EngineRDAP,
		EngineTLS,
		EngineHTTP,
		EngineTech,
		EngineThreatIntel,
	}
}

// EngineStatus describes the outcome of a single inspection engine.
type EngineStatus string

// Supported per-engine statuses.
const (
	EnginePass        EngineStatus = "PASS"
	EngineWarn        EngineStatus = "WARN"
	EngineFail        EngineStatus = "FAIL"
	EngineSkipped     EngineStatus = "SKIPPED"
	EngineUnavailable EngineStatus = "UNAVAILABLE"
)

// Target holds a normalized domain or URL inspection target.
type Target struct {
	Raw      string     `json:"raw"`
	Kind     TargetKind `json:"kind"`
	Scheme   string     `json:"scheme"`
	Host     string     `json:"host"`
	Port     string     `json:"port,omitempty"`
	UserInfo string     `json:"userinfo,omitempty"`
	Path     string     `json:"path,omitempty"`
	Query    string     `json:"query,omitempty"`
	ProbeURL string     `json:"probe_url"`
}

// EngineResult captures the status, score impact, and observations of one engine.
type EngineResult struct {
	Name        EngineName   `json:"name"`
	Status      EngineStatus `json:"status"`
	ScoreImpact int          `json:"score_impact"`
	Summary     string       `json:"summary"`
	Details     []string     `json:"details,omitempty"`
	DurationMs  int64        `json:"duration_ms"`
}

// TechSignature represents a passively detected technology or infrastructure clue.
type TechSignature struct {
	Name       string `json:"name"`
	Category   string `json:"category"`
	Evidence   string `json:"evidence"`
	Confidence string `json:"confidence"`
}

// Options configures a passive domain or URL safety inspection.
type Options struct {
	Offline bool
	Engines []EngineName
	Timeout time.Duration
}

// ParseEngines validates and deduplicates a list of engine names.
// When empty, all engines are enabled.
func ParseEngines(raw []string) ([]EngineName, error) {
	if len(raw) == 0 {
		return AllEngines(), nil
	}
	valid := map[string]EngineName{
		string(EngineLexical):     EngineLexical,
		string(EngineDNS):         EngineDNS,
		string(EngineRDAP):        EngineRDAP,
		string(EngineTLS):         EngineTLS,
		string(EngineHTTP):        EngineHTTP,
		string(EngineTech):        EngineTech,
		string(EngineThreatIntel): EngineThreatIntel,
	}
	seen := make(map[EngineName]bool, len(raw))
	out := make([]EngineName, 0, len(raw))
	for _, item := range raw {
		for _, part := range strings.Split(item, ",") {
			key := strings.ToLower(strings.TrimSpace(part))
			if key == "" {
				continue
			}
			eng, ok := valid[key]
			if !ok {
				return nil, fmt.Errorf("unknown engine %q (supported: lexical, dns, rdap, tls, http, tech, threatintel)", key)
			}
			if !seen[eng] {
				seen[eng] = true
				out = append(out, eng)
			}
		}
	}
	if len(out) == 0 {
		return AllEngines(), nil
	}
	return out, nil
}

// NormalizeTarget parses and normalizes a raw domain or URL input.
func NormalizeTarget(raw string, expectedKind TargetKind) (Target, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return Target{}, errors.New("target must not be empty")
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return Target{}, errors.New("target must not contain whitespace")
	}

	kind := expectedKind
	if kind == "" {
		if strings.Contains(trimmed, "://") || strings.Contains(trimmed, "/") {
			kind = KindURL
		} else {
			kind = KindDomain
		}
	}

	candidate := trimmed
	if !strings.Contains(candidate, "://") {
		candidate = "https://" + candidate
	} else {
		schemePrefix := strings.ToLower(strings.SplitN(candidate, "://", 2)[0])
		if schemePrefix != "http" && schemePrefix != "https" {
			return Target{}, fmt.Errorf("unsupported URL scheme %q (only http and https are allowed)", schemePrefix)
		}
	}

	parsed, err := url.Parse(candidate)
	if err != nil {
		return Target{}, fmt.Errorf("invalid target %q: %w", raw, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return Target{}, fmt.Errorf("unsupported URL scheme %q (only http and https are allowed)", parsed.Scheme)
	}

	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(parsed.Hostname())), ".")
	if host == "" {
		return Target{}, fmt.Errorf("target %q does not contain a valid host", raw)
	}
	if kind == KindDomain {
		if strings.Contains(trimmed, "://") || (parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
			return Target{}, fmt.Errorf("domain target %q must be a bare hostname without URL scheme or path (use 'dvs url' for full URLs)", raw)
		}
		if net.ParseIP(host) == nil && !isPlausibleHostname(host) {
			return Target{}, fmt.Errorf("invalid domain name %q", raw)
		}
	}

	userInfo := ""
	if parsed.User != nil {
		userInfo = parsed.User.Username()
	}

	scheme := parsed.Scheme
	if scheme == "" {
		scheme = "https"
	}
	port := parsed.Port()
	if port == "" {
		if scheme == "http" {
			port = "80"
		} else {
			port = "443"
		}
	}

	probeHost := host
	if explicitPort := parsed.Port(); explicitPort != "" {
		probeHost = net.JoinHostPort(host, explicitPort)
	}
	probeURL := (&url.URL{
		Scheme:   scheme,
		Host:     probeHost,
		Path:     parsed.Path,
		RawQuery: parsed.RawQuery,
	}).String()

	return Target{
		Raw:      trimmed,
		Kind:     kind,
		Scheme:   scheme,
		Host:     host,
		Port:     port,
		UserInfo: userInfo,
		Path:     parsed.Path,
		Query:    parsed.RawQuery,
		ProbeURL: probeURL,
	}, nil
}

func isPlausibleHostname(host string) bool {
	if len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
	}
	return true
}
