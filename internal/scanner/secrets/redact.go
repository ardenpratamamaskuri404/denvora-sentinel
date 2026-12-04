// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package secrets implements Sentinel's offline RE2 Secret Scanner and strict
// pre-output redaction pipeline.
package secrets

import (
	"strings"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/rules"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/tui/styles"
)

const (
	redactedPlaceholder = "[REDACTED]"
	maxEvidenceLen      = 120
)

// RedactValue masks a raw secret string according to docs/SECURITY-RULES.md 5.1.
func RedactValue(raw, mode string) string {
	switch mode {
	case rules.RedactPEMHeader:
		return strings.TrimSpace(raw) + " " + redactedPlaceholder
	case rules.RedactURIUserinfo:
		return redactURIUserinfo(raw)
	case rules.RedactPrefixSuffix:
		if len(raw) <= 12 {
			return redactedPlaceholder
		}
		return raw[:4] + "****" + raw[len(raw)-4:]
	case rules.RedactFull:
		return redactedPlaceholder
	default:
		return redactedPlaceholder
	}
}

func redactURIUserinfo(raw string) string {
	schemeIdx := strings.Index(raw, "://")
	if schemeIdx < 0 {
		return redactedPlaceholder
	}
	rest := raw[schemeIdx+3:]
	atIdx := strings.Index(rest, "@")
	if atIdx < 0 {
		return redactedPlaceholder
	}
	userinfo := rest[:atIdx]
	colonIdx := strings.Index(userinfo, ":")
	if colonIdx < 0 {
		return raw[:schemeIdx+3] + redactedPlaceholder + rest[atIdx:]
	}
	user := userinfo[:colonIdx]
	return raw[:schemeIdx+3] + user + ":" + redactedPlaceholder + rest[atIdx:]
}

// BuildEvidence formats a sanitized, redacted evidence string for a finding.
func BuildEvidence(line string, capStart, capEnd int, mode string, showContext bool) (maskedToken, evidence string) {
	if capStart < 0 || capEnd > len(line) || capStart >= capEnd {
		return redactedPlaceholder, redactedPlaceholder
	}
	raw := line[capStart:capEnd]
	maskedToken = styles.SanitizeText(RedactValue(raw, mode))

	if !showContext {
		return maskedToken, maskedToken
	}

	redactedLine := strings.ReplaceAll(line, raw, maskedToken)
	redactedLine = strings.TrimSpace(styles.SanitizeText(redactedLine))
	if len(redactedLine) > maxEvidenceLen {
		redactedLine = redactedLine[:maxEvidenceLen-3] + "..."
	}
	return maskedToken, redactedLine
}
