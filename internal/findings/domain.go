// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package findings

// DomainEngineSummary captures one passive engine's result inside a domain assessment.
type DomainEngineSummary struct {
	Name        string   `json:"name"`
	Status      string   `json:"status"`
	ScoreImpact int      `json:"score_impact"`
	Summary     string   `json:"summary"`
	Details     []string `json:"details,omitempty"`
	DurationMs  int64    `json:"duration_ms"`
}

// TechFingerprint describes a passively detected infrastructure, server, or framework clue.
type TechFingerprint struct {
	Name       string `json:"name"`
	Category   string `json:"category"`
	Evidence   string `json:"evidence"`
	Confidence string `json:"confidence"`
}

// DomainAssessment captures multi-engine safety verdict and passive technology clues
// for a inspected domain or URL target.
type DomainAssessment struct {
	Target        string                `json:"target"`
	Kind          string                `json:"kind"`
	Verdict       string                `json:"verdict"`
	RiskScore     int                   `json:"risk_score"`
	FinalURL      string                `json:"final_url,omitempty"`
	ResolvedIPs   []string              `json:"resolved_ips,omitempty"`
	RedirectChain []string              `json:"redirect_chain,omitempty"`
	Engines       []DomainEngineSummary `json:"engines"`
	TechStack     []TechFingerprint     `json:"tech_stack,omitempty"`
}
