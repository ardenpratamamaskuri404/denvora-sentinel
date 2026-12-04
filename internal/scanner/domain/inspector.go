// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/engine"
)

// InspectorConfig configures a multi-engine passive domain or URL safety scan.
type InspectorConfig struct {
	Kind        TargetKind
	Offline     bool
	Engines     []EngineName
	Timeout     time.Duration
	Resolver    DNSResolver
	RDAP        RDAPConfig
	TLS         TLSConfig
	HTTP        HTTPConfig
	ThreatIntel ThreatIntelConfig
}

// InspectionResult contains normalized findings, diagnostics, and the structured multi-engine assessment.
type InspectionResult struct {
	Findings    []findings.Finding
	Diagnostics []findings.Diagnostic
	Assessment  findings.DomainAssessment
}

// Inspect executes passive safety and technology-fingerprint engines against a raw domain or URL.
func Inspect(ctx context.Context, rawTarget string, cfg InspectorConfig) (InspectionResult, error) {
	target, err := NormalizeTarget(rawTarget, cfg.Kind)
	if err != nil {
		return InspectionResult{}, err
	}

	enabledList := cfg.Engines
	if len(enabledList) == 0 {
		enabledList = AllEngines()
	}
	enabled := make(map[EngineName]bool, len(enabledList))
	for _, name := range enabledList {
		enabled[name] = true
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	var allFindings []findings.Finding
	var diags []findings.Diagnostic
	var engineResults []EngineResult
	var techStack []TechSignature
	var resolvedIPs []string
	var redirectChain []string
	finalURL := ""

	now := time.Now().UTC()

	// 1. Lexical engine (always offline-capable).
	if enabled[EngineLexical] {
		lexRes, lexFindings := AnalyzeLexical(target)
		engineResults = append(engineResults, lexRes)
		allFindings = append(allFindings, lexFindings...)
	}

	if cfg.Offline {
		diags = append(diags, findings.Diagnostic{
			Level:     findings.DiagInfo,
			Code:      "DOMAIN_OFFLINE_MODE",
			Message:   "--offline mode enabled: only lexical/homograph analysis ran; live DNS, RDAP, TLS, HTTP, tech, and Threat-Intel probes were skipped",
			Path:      target.Raw,
			Scanner:   "domain",
			Timestamp: now,
		})
		for _, netEng := range []EngineName{EngineDNS, EngineRDAP, EngineTLS, EngineHTTP, EngineTech, EngineThreatIntel} {
			if enabled[netEng] {
				engineResults = append(engineResults, EngineResult{
					Name:    netEng,
					Status:  EngineSkipped,
					Summary: "Skipped (--offline mode enabled)",
				})
			}
		}
	} else {
		// 2. DNS & mail posture engine.
		if enabled[EngineDNS] {
			dnsOut := AnalyzeDNS(ctx, target, cfg.Resolver)
			engineResults = append(engineResults, dnsOut.Result)
			allFindings = append(allFindings, dnsOut.Findings...)
			resolvedIPs = dnsOut.ResolvedIPs
			techStack = append(techStack, dnsOut.Tech...)
		}

		// 3. RDAP domain age & registrar engine.
		if enabled[EngineRDAP] {
			rdapCfg := cfg.RDAP
			if rdapCfg.HTTPClient == nil {
				rdapCfg.HTTPClient = NewSafeHTTPClient(timeout, cfg.HTTP.AllowLoopbackForTest, defaultMaxRedirects)
			}
			rdapRes, rdapFindings := AnalyzeRDAP(ctx, target, rdapCfg)
			engineResults = append(engineResults, rdapRes)
			allFindings = append(allFindings, rdapFindings...)
		}

		// 4. TLS certificate engine.
		if enabled[EngineTLS] {
			tlsCfg := cfg.TLS
			if tlsCfg.Timeout <= 0 {
				tlsCfg.Timeout = timeout
			}
			tlsRes, tlsFindings := AnalyzeTLS(ctx, target, tlsCfg)
			engineResults = append(engineResults, tlsRes)
			allFindings = append(allFindings, tlsFindings...)
		}

		// 5 & 6. Passive HTTP security headers, redirect trace & tech fingerprint.
		if enabled[EngineHTTP] || enabled[EngineTech] {
			httpCfg := cfg.HTTP
			if httpCfg.Timeout <= 0 {
				httpCfg.Timeout = timeout
			}
			httpOut := AnalyzeHTTPAndTech(ctx, target, httpCfg)
			if enabled[EngineHTTP] {
				engineResults = append(engineResults, httpOut.HTTPResult)
				allFindings = append(allFindings, httpOut.Findings...)
			}
			redirectChain = httpOut.RedirectChain
			finalURL = httpOut.FinalURL
			if enabled[EngineTech] {
				techStack = dedupTech(append(techStack, httpOut.Tech...))
				techRes := httpOut.TechResult
				if len(techStack) > 0 {
					techRes.Status = EnginePass
					techRes.Summary = fmt.Sprintf("Detected %d passive infrastructure/tech clue(s)", len(techStack))
					details := make([]string, 0, len(techStack))
					for _, t := range techStack {
						details = append(details, fmt.Sprintf("%s [%s] (%s)", t.Name, t.Category, t.Evidence))
					}
					techRes.Details = details
				}
				engineResults = append(engineResults, techRes)
			}
		}

		// 7. Passive Threat-Intel IOC lookup.
		if enabled[EngineThreatIntel] {
			tiCfg := cfg.ThreatIntel
			if tiCfg.HTTPClient == nil {
				tiCfg.HTTPClient = NewSafeHTTPClient(timeout, cfg.HTTP.AllowLoopbackForTest, defaultMaxRedirects)
			}
			tiRes, tiFindings := AnalyzeThreatIntel(ctx, target, tiCfg)
			engineResults = append(engineResults, tiRes)
			allFindings = append(allFindings, tiFindings...)
		}
	}

	if !cfg.Offline && len(techStack) > 0 && !enabled[EngineHTTP] && enabled[EngineTech] {
		// Tech already populated cleanly above; keep slice deduped.
		techStack = dedupTech(techStack)
	}

	score, verdict := scoreVerdict(engineResults, allFindings)
	engine.SortFindings(allFindings)

	engineSummaries := make([]findings.DomainEngineSummary, 0, len(engineResults))
	for _, er := range engineResults {
		engineSummaries = append(engineSummaries, findings.DomainEngineSummary{
			Name:        string(er.Name),
			Status:      string(er.Status),
			ScoreImpact: er.ScoreImpact,
			Summary:     er.Summary,
			Details:     er.Details,
			DurationMs:  er.DurationMs,
		})
	}

	techHints := make([]findings.TechFingerprint, 0, len(techStack))
	for _, t := range techStack {
		techHints = append(techHints, findings.TechFingerprint{
			Name:       t.Name,
			Category:   t.Category,
			Evidence:   t.Evidence,
			Confidence: t.Confidence,
		})
	}

	diags = append(diags, findings.Diagnostic{
		Level:     verdictDiagLevel(verdict),
		Code:      "DOMAIN_VERDICT_" + string(verdict),
		Message:   fmt.Sprintf("Domain safety verdict for %s: %s (risk score %d/100)", target.Raw, verdict, score),
		Path:      target.Raw,
		Scanner:   "domain",
		Timestamp: now,
	})

	if len(techHints) > 0 {
		names := make([]string, 0, len(techHints))
		for _, t := range techHints {
			names = append(names, t.Name)
		}
		diags = append(diags, findings.Diagnostic{
			Level:     findings.DiagInfo,
			Code:      "DOMAIN_TECH_DETECTED",
			Message:   "Passive tech clues: " + strings.Join(names, ", "),
			Path:      target.Raw,
			Scanner:   "domain",
			Timestamp: now,
		})
	}

	return InspectionResult{
		Findings:    allFindings,
		Diagnostics: diags,
		Assessment: findings.DomainAssessment{
			Target:        target.Raw,
			Kind:          string(target.Kind),
			Verdict:       string(verdict),
			RiskScore:     score,
			FinalURL:      finalURL,
			ResolvedIPs:   resolvedIPs,
			RedirectChain: redirectChain,
			Engines:       engineSummaries,
			TechStack:     techHints,
		},
	}, nil
}

func scoreVerdict(engines []EngineResult, list []findings.Finding) (int, Verdict) {
	score := 0
	for _, er := range engines {
		score += er.ScoreImpact
	}
	if score > 100 {
		score = 100
	}

	hasHighOrCrit := false
	hasMedium := false
	for _, f := range list {
		if f.Severity == findings.SeverityCritical || f.Severity == findings.SeverityHigh {
			hasHighOrCrit = true
		}
		if f.Severity == findings.SeverityMedium {
			hasMedium = true
		}
	}

	switch {
	case score >= 45 || hasHighOrCrit:
		return score, VerdictRisky
	case score >= 15 || hasMedium || len(list) > 0:
		return score, VerdictCaution
	default:
		return score, VerdictSafe
	}
}

func verdictDiagLevel(v Verdict) findings.DiagnosticLevel {
	switch v {
	case VerdictRisky:
		return findings.DiagError
	case VerdictCaution:
		return findings.DiagWarn
	default:
		return findings.DiagInfo
	}
}

func dedupTech(list []TechSignature) []TechSignature {
	seen := make(map[string]bool, len(list))
	out := make([]TechSignature, 0, len(list))
	for _, item := range list {
		if seen[item.Name] {
			continue
		}
		seen[item.Name] = true
		out = append(out, item)
	}
	return out
}
