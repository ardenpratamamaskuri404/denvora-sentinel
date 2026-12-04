// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package report serializes sanitized Denvora Sentinel findings and scan
// summaries to versioned JSON and human-readable terminal formats.
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/tui/styles"
)

// TextOptions controls verbosity of human-readable report output.
type TextOptions struct {
	Verbose bool
	Quiet   bool
}

// MarshalJSON formats rep as indented JSON conforming to schema v1.0.0.
func MarshalJSON(rep findings.Report) ([]byte, error) {
	if rep.Findings == nil {
		rep.Findings = []findings.Finding{}
	}
	if rep.Diagnostics == nil {
		rep.Diagnostics = []findings.Diagnostic{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		return nil, fmt.Errorf("encode JSON report: %w", err)
	}
	return buf.Bytes(), nil
}

// WriteJSON writes a versioned JSON report to w.
func WriteJSON(w io.Writer, rep findings.Report) error {
	data, err := MarshalJSON(rep)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

// WriteFile writes serialized report bytes to outputPath with restrictive permissions.
func WriteFile(outputPath string, data []byte) error {
	dir := filepath.Dir(outputPath)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("create output directory %q: %w", dir, err)
		}
	}
	if err := os.WriteFile(outputPath, data, 0o600); err != nil {
		return fmt.Errorf("write report %q: %w", outputPath, err)
	}
	return nil
}

// WriteText renders a human-readable security scan summary and findings list.
func WriteText(w io.Writer, rep findings.Report, opts TextOptions) error {
	if opts.Quiet {
		_, err := fmt.Fprintf(
			w,
			"scan=%s files=%d skipped=%d findings=%d (crit=%d high=%d med=%d low=%d info=%d)\n",
			rep.Scan.ID,
			rep.Summary.FilesScanned,
			rep.Summary.FilesSkipped,
			rep.Summary.TotalFindings,
			rep.Summary.BySeverity.Critical,
			rep.Summary.BySeverity.High,
			rep.Summary.BySeverity.Medium,
			rep.Summary.BySeverity.Low,
			rep.Summary.BySeverity.Info,
		)
		return err
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Denvora Sentinel Scan Summary (%s)\n", rep.Scan.ID)
	fmt.Fprintf(&b, "Target:   %s\n", styles.SanitizeText(rep.Scan.Target))
	fmt.Fprintf(&b, "Modules:  %s\n", strings.Join(rep.Scan.Modules, ", "))
	if rep.DomainAssessment != nil {
		da := rep.DomainAssessment
		fmt.Fprintf(&b, "Verdict:  %s (risk score %d/100)\n", styles.SanitizeText(da.Verdict), da.RiskScore)
		if da.FinalURL != "" && da.FinalURL != da.Target {
			fmt.Fprintf(&b, "FinalURL: %s\n", styles.SanitizeText(da.FinalURL))
		}
		if len(da.ResolvedIPs) > 0 {
			fmt.Fprintf(&b, "IPs:      %s\n", styles.SanitizeText(strings.Join(da.ResolvedIPs, ", ")))
		}
		writeDomainAssessmentText(&b, da, opts.Verbose)
	} else {
		fmt.Fprintf(&b, "Files:    %d scanned, %d skipped (%dms)\n", rep.Summary.FilesScanned, rep.Summary.FilesSkipped, rep.Scan.DurationMs)
	}
	fmt.Fprintf(
		&b,
		"Findings: %d total (critical=%d, high=%d, medium=%d, low=%d, info=%d)\n",
		rep.Summary.TotalFindings,
		rep.Summary.BySeverity.Critical,
		rep.Summary.BySeverity.High,
		rep.Summary.BySeverity.Medium,
		rep.Summary.BySeverity.Low,
		rep.Summary.BySeverity.Info,
	)

	if len(rep.Findings) == 0 {
		b.WriteString("\nNo findings detected by active rules.\n")
	} else {
		b.WriteString("\nFindings:\n")
		for i, f := range rep.Findings {
			fmt.Fprintf(
				&b,
				"\n[%d] [%s | confidence=%s] %s (%s)\n",
				i+1,
				strings.ToUpper(string(f.Severity)),
				f.Confidence,
				styles.SanitizeText(f.Title),
				f.RuleID,
			)
			fmt.Fprintf(&b, "    Location:    %s:%d\n", styles.SanitizeText(f.Path), f.Line)
			fmt.Fprintf(&b, "    Evidence:    %s\n", styles.SanitizeText(f.Evidence))
			fmt.Fprintf(&b, "    Remediation: %s\n", styles.SanitizeText(f.Remediation))
		}
	}

	if opts.Verbose && len(rep.Diagnostics) > 0 {
		b.WriteString("\nDiagnostics:\n")
		for _, d := range rep.Diagnostics {
			fmt.Fprintf(&b, "  - [%s] %s (%s): %s\n", strings.ToUpper(string(d.Level)), d.Code, styles.SanitizeText(d.Path), styles.SanitizeText(d.Message))
		}
	} else {
		for _, d := range rep.Diagnostics {
			if d.Code == "ADVISORY_CHECK_COMPLETE" || d.Code == "ADVISORY_DATA_UNAVAILABLE" {
				fmt.Fprintf(&b, "\nAdvisory Status [%s]: %s\n", d.Code, styles.SanitizeText(d.Message))
			}
		}
	}

	_, err := io.WriteString(w, b.String())
	return err
}

func writeDomainAssessmentText(b *strings.Builder, da *findings.DomainAssessment, verbose bool) {
	if len(da.Engines) > 0 {
		b.WriteString("\nInspection Engines:\n")
		for _, eng := range da.Engines {
			fmt.Fprintf(b, "  - %-8s [%-11s] %s\n", eng.Name, eng.Status, styles.SanitizeText(eng.Summary))
			if verbose {
				for _, det := range eng.Details {
					fmt.Fprintf(b, "      %s\n", styles.SanitizeText(det))
				}
			}
		}
	}
	if len(da.TechStack) > 0 {
		b.WriteString("\nDetected Infrastructure & Tech Clues:\n")
		for _, t := range da.TechStack {
			fmt.Fprintf(b, "  - %-20s [%s] (%s)\n", styles.SanitizeText(t.Name), styles.SanitizeText(t.Category), styles.SanitizeText(t.Evidence))
		}
	}
}
