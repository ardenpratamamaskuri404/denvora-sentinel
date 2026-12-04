// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/app"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/report"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/rules"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/sbom"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/domain"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/engine"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/githistory"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/storage"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/updater"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/version"
	"github.com/spf13/cobra"
)

func newRulesCmd(state *appState) *cobra.Command {
	var moduleFilter string
	var format string

	cmd := &cobra.Command{
		Use:   "rules",
		Short: "List enabled detection rules, modules, and rule-set version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format = strings.ToLower(strings.TrimSpace(format))
			if format != "text" && format != "json" {
				return newInvalidArgsError(fmt.Errorf("invalid --format %q: expected text or json", format))
			}

			svc, err := state.serviceFor(".")
			if err != nil {
				return err
			}

			type ruleProvider interface {
				Rules() ([]rules.Rule, string)
			}
			if rp, ok := svc.(ruleProvider); ok {
				list, ruleVer := rp.Rules()
				var filtered []rules.Rule
				for _, r := range list {
					if moduleFilter == "" || strings.EqualFold(r.Module, moduleFilter) {
						filtered = append(filtered, r)
					}
				}
				if format == "json" {
					payload := struct {
						RuleSetVersion string       `json:"rule_set_version"`
						Rules          []rules.Rule `json:"rules"`
					}{
						RuleSetVersion: ruleVer,
						Rules:          filtered,
					}
					enc := json.NewEncoder(cmd.OutOrStdout())
					enc.SetIndent("", "  ")
					return enc.Encode(payload)
				}

				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Rule-set version: %s\n", ruleVer)
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "RULE ID          MODULE   SEVERITY  CONFIDENCE  TITLE")
				for _, r := range filtered {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%-16s %-8s %-9s %-11s %s\n",
						r.ID, r.Module, r.Severity, r.Confidence, r.Title)
				}
				return nil
			}

			mods := svc.Modules()
			if format == "json" {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(mods)
			}
			for _, m := range mods {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%-14s %-12s %-11s %s\n", m.ID, m.TargetVersion, m.Status, m.Description)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&moduleFilter, "module", "", "filter by module id (secrets, audit-config, deps, code)")
	cmd.Flags().StringVar(&format, "format", "text", "output format (text|json)")
	return cmd
}

func newScanCmd(state *appState) *cobra.Command {
	return newScannerSubcommand(state, scannerCmdSpec{
		use:         "scan <path>",
		short:       "Run enabled local scanners against a project directory",
		modules:     []string{"secrets", "audit-config", "deps", "code"},
		allowCtx:    false,
		implemented: true,
	})
}

func newSecretsCmd(state *appState) *cobra.Command {
	return newScannerSubcommand(state, scannerCmdSpec{
		use:         "secrets <path>",
		short:       "Run only the Secret Scanner",
		modules:     []string{"secrets"},
		allowCtx:    true,
		implemented: true,
	})
}

func newAuditConfigCmd(state *appState) *cobra.Command {
	return newScannerSubcommand(state, scannerCmdSpec{
		use:         "audit-config <path>",
		short:       "Inspect local configuration files for risky settings",
		modules:     []string{"audit-config"},
		allowCtx:    false,
		implemented: true,
	})
}

func newDepsCmd(state *appState) *cobra.Command {
	return newScannerSubcommand(state, scannerCmdSpec{
		use:         "deps <path>",
		short:       "Inspect manifests and lockfiles for dependency advisories",
		modules:     []string{"deps"},
		allowCtx:    false,
		implemented: true,
	})
}

func newCodeCmd(state *appState) *cobra.Command {
	return newScannerSubcommand(state, scannerCmdSpec{
		use:         "code <path>",
		short:       "Run heuristic Go, JS/TS, and Python code security checks",
		modules:     []string{"code"},
		allowCtx:    false,
		implemented: true,
	})
}

func newGitHistoryCmd(state *appState) *cobra.Command {
	var (
		format      string
		outputPath  string
		failOn      string
		noHistory   bool
		maxCommits  int
		showContext bool
		printHook   bool
		installHook bool
		forceHook   bool
	)

	cmd := &cobra.Command{
		Use:   "git-history [path]",
		Short: "Scan Git commit history for leaked secrets with redaction and optional pre-commit hook",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := "."
			if len(args) == 1 {
				target = args[0]
			}
			if printHook {
				_, _ = fmt.Fprint(cmd.OutOrStdout(), githistory.PreCommitHookScript())
				return nil
			}
			if installHook {
				hookPath, err := githistory.InstallPreCommitHook(cmd.Context(), target, forceHook)
				if err != nil {
					if errors.Is(err, engine.ErrTargetUnavailable) {
						return &ExitError{Code: ExitUnavailable, Err: err}
					}
					return &ExitError{Code: ExitGeneralError, Err: err}
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Installed Denvora Sentinel pre-commit hook at %s\n", hookPath)
				return nil
			}

			if err := validateOutputFlags(cmd, state, &format, &failOn); err != nil {
				return err
			}
			if maxCommits < 0 {
				return newInvalidArgsError(errors.New("--max-commits must be non-negative"))
			}

			svc, err := state.serviceFor(".")
			if err != nil {
				return err
			}
			rep, err := svc.StartScan(cmd.Context(), app.ScanRequest{
				Target:      target,
				Modules:     []string{"git-history"},
				NoHistory:   noHistory,
				ShowContext: showContext,
				MaxCommits:  maxCommits,
				FailOn:      findings.Severity(failOn),
			})
			if err != nil {
				if errors.Is(err, engine.ErrTargetUnavailable) {
					return &ExitError{Code: ExitUnavailable, Err: err}
				}
				return &ExitError{Code: ExitScanIncomplete, Err: err}
			}
			if err := emitScanOutput(cmd, rep, format, outputPath, state.verbose, state.quiet); err != nil {
				return err
			}
			if failOn != "" && meetsThreshold(rep.Findings, findings.Severity(failOn)) {
				return &ExitError{
					Code: ExitThreshold,
					Err:  fmt.Errorf("git history scan detected leaks at or above %s threshold", failOn),
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&format, "format", "text", "output format (text|json|sarif|html)")
	cmd.Flags().StringVar(&outputPath, "output", "", "write output report to path")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "exit with code 3 when findings meet or exceed severity")
	cmd.Flags().BoolVar(&noHistory, "no-history", false, "do not persist scan metadata in local history")
	cmd.Flags().IntVar(&maxCommits, "max-commits", 100, "maximum number of recent commits to scan")
	cmd.Flags().BoolVar(&showContext, "show-context", false, "include redacted diff line context")
	cmd.Flags().BoolVar(&printHook, "print-hook", false, "print recommended .git/hooks/pre-commit script and exit")
	cmd.Flags().BoolVar(&installHook, "install-hook", false, "install pre-commit hook script into target repository")
	cmd.Flags().BoolVar(&forceHook, "force", false, "overwrite existing pre-commit hook when used with --install-hook")
	return cmd
}

func newDomainCmd(state *appState) *cobra.Command {
	return newDomainInspectSubcommand(state, "domain <domain>", "Inspect domain safety verdict and passive infrastructure clues", domain.KindDomain)
}

func newURLCmd(state *appState) *cobra.Command {
	return newDomainInspectSubcommand(state, "url <url>", "Inspect URL safety verdict, redirects, headers, and tech clues", domain.KindURL)
}

func newDomainInspectSubcommand(state *appState, use, short string, kind domain.TargetKind) *cobra.Command {
	var (
		format     string
		outputPath string
		failOn     string
		noHistory  bool
		offline    bool
		engines    []string
		timeout    time.Duration
	)

	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateOutputFlags(cmd, state, &format, &failOn); err != nil {
				return err
			}
			if timeout <= 0 {
				return newInvalidArgsError(errors.New("--timeout must be positive"))
			}
			if _, err := domain.ParseEngines(engines); err != nil {
				return newInvalidArgsError(err)
			}
			if _, err := domain.NormalizeTarget(args[0], kind); err != nil {
				return newInvalidArgsError(err)
			}

			svc, err := state.serviceFor(".")
			if err != nil {
				return err
			}
			rep, err := svc.StartScan(cmd.Context(), app.ScanRequest{
				Target:     args[0],
				Modules:    []string{"domain"},
				Offline:    offline,
				NoHistory:  noHistory,
				FailOn:     findings.Severity(failOn),
				DomainKind: string(kind),
				Engines:    engines,
				Timeout:    timeout,
			})
			if err != nil {
				return &ExitError{Code: ExitScanIncomplete, Err: err}
			}
			if err := emitScanOutput(cmd, rep, format, outputPath, state.verbose, state.quiet); err != nil {
				return err
			}
			if failOn != "" && meetsThreshold(rep.Findings, findings.Severity(failOn)) {
				return &ExitError{
					Code: ExitThreshold,
					Err:  fmt.Errorf("inspection detected findings at or above %s threshold", failOn),
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&format, "format", "text", "output format (text|json|sarif|html)")
	cmd.Flags().StringVar(&outputPath, "output", "", "write output report to path")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "exit with code 3 when findings meet or exceed severity")
	cmd.Flags().BoolVar(&noHistory, "no-history", false, "do not persist inspection metadata in local history")
	cmd.Flags().BoolVar(&offline, "offline", false, "run lexical/homograph analysis only without network probes")
	cmd.Flags().StringArrayVar(&engines, "engines", nil, "engines to run (lexical,dns,rdap,tls,http,tech,threatintel)")
	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Second, "per-probe network timeout")
	return cmd
}

func validateOutputFlags(cmd *cobra.Command, state *appState, format, failOn *string) error {
	if !cmd.Flags().Changed("format") {
		*format = state.loaded.Config.Output.Format
	}
	*format = strings.ToLower(strings.TrimSpace(*format))
	switch *format {
	case "text", "json", "sarif", "html":
	default:
		return newInvalidArgsError(fmt.Errorf("invalid --format %q: expected text, json, sarif, or html", *format))
	}

	if !cmd.Flags().Changed("fail-on") {
		*failOn = state.loaded.Config.Output.FailOn
	}
	*failOn = strings.ToLower(strings.TrimSpace(*failOn))
	if *failOn != "" && !findings.Severity(*failOn).Valid() {
		return newInvalidArgsError(fmt.Errorf("invalid --fail-on %q: expected critical, high, medium, low, or info", *failOn))
	}
	return nil
}

type scannerCmdSpec struct {
	use         string
	short       string
	modules     []string
	allowCtx    bool
	implemented bool
	milestone   string
}

func newScannerSubcommand(state *appState, spec scannerCmdSpec) *cobra.Command {
	var (
		format      string
		outputPath  string
		excludes    []string
		failOn      string
		noHistory   bool
		offline     bool
		showContext bool
	)

	cmd := &cobra.Command{
		Use:   spec.use,
		Short: spec.short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateOutputFlags(cmd, state, &format, &failOn); err != nil {
				return err
			}

			if !spec.implemented {
				return &ExitError{
					Code: ExitScanIncomplete,
					Err:  fmt.Errorf("%s is scheduled for %s: %w", spec.modules[0], spec.milestone, app.ErrNotImplemented),
				}
			}

			svc, err := state.serviceFor(args[0])
			if err != nil {
				return err
			}
			rep, err := svc.StartScan(cmd.Context(), app.ScanRequest{
				Target:      args[0],
				Modules:     spec.modules,
				Exclude:     excludes,
				Offline:     offline,
				NoHistory:   noHistory,
				ShowContext: showContext,
				FailOn:      findings.Severity(failOn),
			})
			if err != nil {
				if errors.Is(err, engine.ErrTargetUnavailable) {
					return &ExitError{Code: ExitUnavailable, Err: err}
				}
				return &ExitError{Code: ExitScanIncomplete, Err: err}
			}

			if err := emitScanOutput(cmd, rep, format, outputPath, state.verbose, state.quiet); err != nil {
				return err
			}

			if failOn != "" && meetsThreshold(rep.Findings, findings.Severity(failOn)) {
				return &ExitError{
					Code: ExitThreshold,
					Err:  fmt.Errorf("scan detected findings at or above %s threshold", failOn),
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&format, "format", "text", "output format (text|json|sarif|html)")
	cmd.Flags().StringVar(&outputPath, "output", "", "write output report to path")
	cmd.Flags().StringArrayVar(&excludes, "exclude", nil, "exclude glob pattern (repeatable)")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "exit with code 3 when findings meet or exceed severity")
	cmd.Flags().BoolVar(&noHistory, "no-history", false, "do not persist scan metadata in local history")
	cmd.Flags().BoolVar(&offline, "offline", false, "disable optional network lookups")
	if spec.allowCtx {
		cmd.Flags().BoolVar(&showContext, "show-context", false, "include redacted line context")
	}
	return cmd
}

func emitScanOutput(cmd *cobra.Command, rep findings.Report, format, outputPath string, verbose, quiet bool) error {
	switch format {
	case "json", "sarif", "html":
		var (
			raw   []byte
			err   error
			label = strings.ToUpper(format)
		)
		switch format {
		case "json":
			raw, err = report.MarshalJSON(rep)
		case "sarif":
			raw, err = report.MarshalSARIF(rep)
			label = "SARIF 2.1.0"
		case "html":
			raw, err = report.MarshalHTML(rep)
		}
		if err != nil {
			return err
		}
		if outputPath != "" {
			if err := report.WriteFile(outputPath, raw); err != nil {
				return err
			}
			if !quiet {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Wrote %s report to %s (%d findings)\n", label, outputPath, rep.Summary.TotalFindings)
			}
			return nil
		}
		_, err = cmd.OutOrStdout().Write(raw)
		return err
	}

	if outputPath != "" {
		raw, err := report.MarshalJSON(rep)
		if err != nil {
			return err
		}
		if err := report.WriteFile(outputPath, raw); err != nil {
			return err
		}
	}
	return report.WriteText(cmd.OutOrStdout(), rep, report.TextOptions{
		Verbose: verbose,
		Quiet:   quiet,
	})
}

func meetsThreshold(list []findings.Finding, threshold findings.Severity) bool {
	minRank := threshold.Rank()
	if minRank <= 0 {
		return false
	}
	for _, f := range list {
		if f.Severity.Rank() >= minRank {
			return true
		}
	}
	return false
}

func newFindingsCmd(state *appState) *cobra.Command {
	var scanID, severity, format string
	var limit int

	cmd := &cobra.Command{
		Use:   "findings",
		Short: "Browse persisted sanitized findings from local history",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format = strings.ToLower(strings.TrimSpace(format))
			if format != "text" && format != "json" {
				return newInvalidArgsError(fmt.Errorf("invalid --format %q: expected text or json", format))
			}
			sev := findings.Severity(strings.ToLower(strings.TrimSpace(severity)))
			if sev != "" && !sev.Valid() {
				return newInvalidArgsError(fmt.Errorf("invalid --severity %q", severity))
			}

			svc, err := state.serviceFor(".")
			if err != nil {
				return err
			}
			hp, ok := svc.(app.HistoryProvider)
			if !ok {
				return &ExitError{Code: ExitUnavailable, Err: fmt.Errorf("history provider unavailable: %w", app.ErrNotImplemented)}
			}
			list, err := hp.Findings(cmd.Context(), scanID, sev, limit)
			if err != nil {
				return &ExitError{Code: ExitUnavailable, Err: err}
			}

			if format == "json" {
				if list == nil {
					list = []findings.Finding{}
				}
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				return enc.Encode(list)
			}

			if len(list) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No persisted findings found.")
				return nil
			}
			for i, f := range list {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "[%d] [%s] %s (%s) — %s:%d | %s\n",
					i+1, strings.ToUpper(string(f.Severity)), f.Title, f.RuleID, f.Path, f.Line, f.Evidence)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&scanID, "scan-id", "", "target scan identifier")
	cmd.Flags().StringVar(&severity, "severity", "", "filter by severity")
	cmd.Flags().StringVar(&format, "format", "text", "output format (text|json)")
	cmd.Flags().IntVar(&limit, "limit", 100, "maximum number of findings to display")
	return cmd
}

func newHistoryCmd(state *appState) *cobra.Command {
	var before, format string
	var yes bool
	var limit int

	historyCmd := &cobra.Command{
		Use:   "history",
		Short: "List saved local scan history",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format = strings.ToLower(strings.TrimSpace(format))
			if format != "text" && format != "json" {
				return newInvalidArgsError(fmt.Errorf("invalid --format %q: expected text or json", format))
			}
			svc, err := state.serviceFor(".")
			if err != nil {
				return err
			}
			hp, ok := svc.(app.HistoryProvider)
			if !ok {
				return &ExitError{Code: ExitUnavailable, Err: fmt.Errorf("history provider unavailable: %w", app.ErrNotImplemented)}
			}
			scans, err := hp.History(cmd.Context(), limit)
			if err != nil {
				return &ExitError{Code: ExitUnavailable, Err: err}
			}
			if format == "json" {
				if scans == nil {
					scans = []findings.Scan{}
				}
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				return enc.Encode(scans)
			}
			if len(scans) == 0 {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "No scan history recorded yet.")
				return nil
			}
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "SCAN ID           STATUS     FINDINGS  MODULES                     TARGET")
			for _, sc := range scans {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%-17s %-10s %-9d %-27s %s\n",
					sc.ID, sc.Status, sc.FindingCount, strings.Join(sc.Modules, ","), sc.Target)
			}
			return nil
		},
	}
	historyCmd.Flags().StringVar(&format, "format", "text", "output format (text|json)")
	historyCmd.Flags().IntVar(&limit, "limit", 25, "maximum number of recent scans to show")

	clearCmd := &cobra.Command{
		Use:   "clear",
		Short: "Delete saved local scan history entries",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !yes {
				return newInvalidArgsError(fmt.Errorf("destructive action requires --yes confirmation"))
			}
			dur, err := parseBeforeDuration(before)
			if err != nil {
				return newInvalidArgsError(err)
			}
			svc, err := state.serviceFor(".")
			if err != nil {
				return err
			}
			hp, ok := svc.(app.HistoryProvider)
			if !ok {
				return &ExitError{Code: ExitUnavailable, Err: fmt.Errorf("history provider unavailable: %w", app.ErrNotImplemented)}
			}
			removed, err := hp.ClearHistory(cmd.Context(), dur)
			if err != nil {
				return &ExitError{Code: ExitUnavailable, Err: err}
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Removed %d scan history entry(ies).\n", removed)
			return nil
		},
	}
	clearCmd.Flags().StringVar(&before, "before", "", "prune scans older than duration (e.g. 30d or 24h)")
	clearCmd.Flags().BoolVar(&yes, "yes", false, "confirm history deletion without prompt")

	historyCmd.AddCommand(clearCmd)
	return historyCmd
}

func newReportCmd(state *appState) *cobra.Command {
	var format, outputPath, scanID string
	cmd := &cobra.Command{
		Use:   "report",
		Short: "Export a report from a saved scan ID (json, html, sarif)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format = strings.ToLower(strings.TrimSpace(format))
			if format != "json" && format != "html" && format != "sarif" {
				return newInvalidArgsError(fmt.Errorf("invalid --format %q: expected json, html, or sarif", format))
			}
			svc, err := state.serviceFor(".")
			if err != nil {
				return err
			}
			hp, ok := svc.(app.HistoryProvider)
			if !ok {
				return &ExitError{Code: ExitUnavailable, Err: fmt.Errorf("history provider unavailable: %w", app.ErrNotImplemented)}
			}
			rep, err := hp.GetReport(cmd.Context(), scanID)
			if err != nil {
				if errors.Is(err, storage.ErrScanNotFound) {
					return &ExitError{Code: ExitUnavailable, Err: err}
				}
				return &ExitError{Code: ExitGeneralError, Err: err}
			}
			return emitScanOutput(cmd, rep, format, outputPath, state.verbose, state.quiet)
		},
	}
	cmd.Flags().StringVar(&format, "format", "json", "report format (json|html|sarif)")
	cmd.Flags().StringVar(&outputPath, "output", "", "destination file path")
	cmd.Flags().StringVar(&scanID, "scan-id", "", "scan ID to export (defaults to latest)")
	return cmd
}

func newInitCmd(_ *appState) *cobra.Command {
	var (
		force      bool
		outputPath string
	)
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Scaffold a project .dvs.yaml configuration file",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dest := strings.TrimSpace(outputPath)
			if dest == "" {
				dest = ".dvs.yaml"
			}
			if !force {
				if _, err := os.Stat(dest); err == nil {
					return &ExitError{
						Code: ExitGeneralError,
						Err:  fmt.Errorf("%s already exists (pass --force to overwrite)", dest),
					}
				} else if !errors.Is(err, os.ErrNotExist) {
					return err
				}
			}
			dir := filepath.Dir(dest)
			if dir != "." && dir != "" {
				if err := os.MkdirAll(dir, 0o750); err != nil {
					return err
				}
			}
			if err := os.WriteFile(dest, []byte(defaultDVSConfigYAML), 0o600); err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Created %s\n", dest)
			return nil
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing .dvs.yaml")
	cmd.Flags().StringVar(&outputPath, "output", ".dvs.yaml", "destination config path")
	return cmd
}

func parseBeforeDuration(raw string) (time.Duration, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return 0, nil
	}
	if strings.HasSuffix(trimmed, "d") {
		daysStr := strings.TrimSuffix(trimmed, "d")
		days, err := strconv.Atoi(daysStr)
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid --before duration %q", raw)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	dur, err := time.ParseDuration(trimmed)
	if err != nil || dur <= 0 {
		return 0, fmt.Errorf("invalid --before duration %q", raw)
	}
	return dur, nil
}

func newCheckCmd(state *appState) *cobra.Command {
	var (
		format     string
		outputPath string
		excludes   []string
		failOn     string
		noHistory  bool
		offline    bool
		engines    []string
		timeout    time.Duration
	)

	cmd := &cobra.Command{
		Use:   "check <path|domain|url>",
		Short: "Smart security check — auto-detects local folder, domain, or URL",
		Long: "Automatically selects the right scanners for any target:\n" +
			"  dvs check .                        Full local scan (secrets, config, deps, code + Go AST)\n" +
			"  dvs check example.com              Domain & phishing safety verdict\n" +
			"  dvs check https://app.example.com  URL redirect, TLS, header, tech & Threat-Intel check\n\n" +
			"Scope Notice: Only scan paths, domains, and URLs you own or are authorized to inspect.\n" +
			"Use --offline to disable live probes or create .dvsignore to adjust local scan scope.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateOutputFlags(cmd, state, &format, &failOn); err != nil {
				return err
			}
			if timeout <= 0 {
				return newInvalidArgsError(errors.New("--timeout must be positive"))
			}

			raw := strings.TrimSpace(args[0])
			var req app.ScanRequest
			isLocalPath := false

			if !strings.Contains(raw, "://") {
				if _, statErr := os.Stat(raw); statErr == nil {
					isLocalPath = true
				}
			}

			if isLocalPath {
				req = app.ScanRequest{
					Target:    raw,
					Modules:   []string{"secrets", "audit-config", "deps", "code"},
					Exclude:   excludes,
					Offline:   offline,
					NoHistory: noHistory,
					FailOn:    findings.Severity(failOn),
				}
			} else if target, normErr := domain.NormalizeTarget(raw, ""); normErr == nil && !looksLikeFilesystemArg(raw) {
				if _, err := domain.ParseEngines(engines); err != nil {
					return newInvalidArgsError(err)
				}
				req = app.ScanRequest{
					Target:     target.Raw,
					Modules:    []string{"domain"},
					Offline:    offline,
					NoHistory:  noHistory,
					FailOn:     findings.Severity(failOn),
					DomainKind: string(target.Kind),
					Engines:    engines,
					Timeout:    timeout,
				}
			} else {
				return &ExitError{
					Code: ExitUnavailable,
					Err:  fmt.Errorf("target %q does not exist locally and is not a valid domain/URL: %w", raw, engine.ErrTargetUnavailable),
				}
			}

			svcTarget := raw
			if !isLocalPath {
				svcTarget = "."
			}
			svc, err := state.serviceFor(svcTarget)
			if err != nil {
				return err
			}
			rep, err := svc.StartScan(cmd.Context(), req)
			if err != nil {
				if errors.Is(err, engine.ErrTargetUnavailable) {
					return &ExitError{Code: ExitUnavailable, Err: err}
				}
				return &ExitError{Code: ExitScanIncomplete, Err: err}
			}
			if err := emitScanOutput(cmd, rep, format, outputPath, state.verbose, state.quiet); err != nil {
				return err
			}
			if failOn != "" && meetsThreshold(rep.Findings, findings.Severity(failOn)) {
				return &ExitError{
					Code: ExitThreshold,
					Err:  fmt.Errorf("check detected findings at or above %s threshold", failOn),
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&format, "format", "text", "output format (text|json|sarif|html)")
	cmd.Flags().StringVar(&outputPath, "output", "", "write output report to path")
	cmd.Flags().StringArrayVar(&excludes, "exclude", nil, "exclude glob pattern for local scans")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "exit with code 3 when findings meet or exceed severity")
	cmd.Flags().BoolVar(&noHistory, "no-history", false, "do not persist scan metadata in local history")
	cmd.Flags().BoolVar(&offline, "offline", false, "disable network lookups (OSV, DNS, RDAP, TLS, HTTP, Threat-Intel)")
	cmd.Flags().StringArrayVar(&engines, "engines", nil, "domain engines (lexical,dns,rdap,tls,http,tech,threatintel)")
	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Second, "per-probe network timeout")
	return cmd
}

func looksLikeFilesystemArg(raw string) bool {
	return raw == "." || raw == ".." ||
		strings.HasPrefix(raw, "./") || strings.HasPrefix(raw, ".\\") ||
		strings.HasPrefix(raw, "/") || strings.Contains(raw, "\\")
}

func newSBOMCmd(state *appState) *cobra.Command {
	var (
		formatFlag string
		outputPath string
	)
	cmd := &cobra.Command{
		Use:   "sbom <path>",
		Short: "Generate CycloneDX 1.5 or SPDX 2.3 JSON SBOM from local manifests",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			sbomFmt, err := sbom.ParseFormat(formatFlag)
			if err != nil {
				return newInvalidArgsError(err)
			}
			res, err := sbom.Generate(cmd.Context(), sbom.Options{
				Target:      args[0],
				Format:      sbomFmt,
				Config:      state.loaded.Config,
				ToolVersion: version.Current().Version,
			})
			if err != nil {
				if errors.Is(err, engine.ErrTargetUnavailable) {
					return &ExitError{Code: ExitUnavailable, Err: err}
				}
				return &ExitError{Code: ExitScanIncomplete, Err: err}
			}
			if outputPath != "" {
				if err := report.WriteFile(outputPath, append(res.Data, '\n')); err != nil {
					return err
				}
				if !state.quiet {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Wrote %s SBOM (%d components) to %s\n", res.Format, res.ComponentCount, outputPath)
				}
				return nil
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), string(res.Data))
			return err
		},
	}
	cmd.Flags().StringVar(&formatFlag, "format", "cyclonedx", "SBOM format (cyclonedx|spdx)")
	cmd.Flags().StringVar(&outputPath, "output", "", "write SBOM JSON to path")
	return cmd
}

func newUpdateCmd() *cobra.Command {
	var (
		checkOnly bool
		format    string
	)
	cmd := &cobra.Command{
		Use:   "update",
		Short: "Check for and install the latest verified GitHub release",
		Long: "Queries the official GitHub Releases API for Denvora Sentinel, checks SemVer,\n" +
			"verifies the official SHA256SUMS digest strictly, and atomically replaces the installed binary.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format = strings.ToLower(strings.TrimSpace(format))
			if format != "text" && format != "json" {
				return newInvalidArgsError(fmt.Errorf("invalid --format %q: expected text or json", format))
			}

			apiURL := os.Getenv("DVS_UPDATE_API_URL")
			res, err := updater.CheckOrUpdate(cmd.Context(), updater.Options{
				CurrentVersion:   version.Current().Version,
				LatestReleaseURL: apiURL,
				CheckOnly:        checkOnly,
			})
			if err != nil {
				return &ExitError{Code: ExitUnavailable, Err: err}
			}

			if format == "json" {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(res)
			}

			out := cmd.OutOrStdout()
			_, _ = fmt.Fprintf(out, "Current version: v%s\nLatest release:  v%s\n", res.CurrentVersion, res.LatestVersion)
			if !res.UpdateAvailable {
				_, _ = fmt.Fprintln(out, "Denvora Sentinel is already up to date.")
				return nil
			}
			if checkOnly {
				_, _ = fmt.Fprintf(out, "Update available (%s). Run `dvs update` to install.\n", res.AssetName)
				return nil
			}
			_, _ = fmt.Fprintf(out, "Verified SHA-256 checksum (%s)\nUpdated binary: %s\n", res.AssetName, res.ExecutablePath)
			return nil
		},
	}
	cmd.Flags().BoolVar(&checkOnly, "check", false, "check whether a newer release is available without modifying files")
	cmd.Flags().StringVar(&format, "format", "text", "output format (text|json)")
	return cmd
}

const defaultDVSConfigYAML = `version: 1

scan:
  exclude:
    - ".git/**"
    - "node_modules/**"
    - "vendor/**"
    - "dist/**"
    - "build/**"
  max_file_size_bytes: 2097152
  follow_symlinks: false
  offline: false

history:
  enabled: true
  retention_days: 90

output:
  format: text
  no_color: false
  fail_on: ""

rules:
  disabled: []

allowlist:
  paths: []
  rules: []
`
