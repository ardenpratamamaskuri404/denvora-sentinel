// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/app"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/spf13/cobra"
)

func newRulesCmd(state *appState) *cobra.Command {
	var moduleFilter string
	var format string

	cmd := &cobra.Command{
		Use:   "rules",
		Short: "List available security modules, rule-set status, and target milestones",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format = strings.ToLower(strings.TrimSpace(format))
			if format != "text" && format != "json" {
				return newInvalidArgsError(fmt.Errorf("invalid --format %q: expected text or json", format))
			}

			mods := state.serviceFor(".").Modules()
			if moduleFilter != "" {
				var filtered []app.ModuleDescriptor
				for _, m := range mods {
					if strings.EqualFold(m.ID, moduleFilter) {
						filtered = append(filtered, m)
					}
				}
				mods = filtered
			}

			if format == "json" {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(mods)
			}

			_, _ = fmt.Fprintln(cmd.OutOrStdout(), "MODULE         VERSION      STATUS     DESCRIPTION")
			for _, m := range mods {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%-14s %-12s %-10s %s\n", m.ID, m.TargetVersion, m.Status, m.Description)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&moduleFilter, "module", "", "filter by module id (secrets, audit-config, deps, code, reports)")
	cmd.Flags().StringVar(&format, "format", "text", "output format (text|json)")
	return cmd
}

func newScanCmd(state *appState) *cobra.Command {
	return newScannerSubcommand(state, scannerCmdSpec{
		use:      "scan <path>",
		short:    "Run enabled local scanners against a project directory",
		modules:  []string{"secrets", "audit-config", "deps", "code"},
		allowCtx: false,
	})
}

func newSecretsCmd(state *appState) *cobra.Command {
	return newScannerSubcommand(state, scannerCmdSpec{
		use:      "secrets <path>",
		short:    "Run only the Secret Scanner (v0.2)",
		modules:  []string{"secrets"},
		allowCtx: true,
	})
}

func newAuditConfigCmd(state *appState) *cobra.Command {
	return newScannerSubcommand(state, scannerCmdSpec{
		use:      "audit-config <path>",
		short:    "Inspect local configuration files for risky settings (v0.3)",
		modules:  []string{"audit-config"},
		allowCtx: false,
	})
}

func newDepsCmd(state *appState) *cobra.Command {
	return newScannerSubcommand(state, scannerCmdSpec{
		use:      "deps <path>",
		short:    "Inspect manifests and lockfiles for dependency advisories (v0.4)",
		modules:  []string{"deps"},
		allowCtx: false,
	})
}

type scannerCmdSpec struct {
	use      string
	short    string
	modules  []string
	allowCtx bool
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
			format = strings.ToLower(strings.TrimSpace(format))
			if format != "text" && format != "json" && format != "sarif" {
				return newInvalidArgsError(fmt.Errorf("invalid --format %q: expected text, json, or sarif", format))
			}
			failOn = strings.ToLower(strings.TrimSpace(failOn))
			if failOn != "" && !findings.Severity(failOn).Valid() {
				return newInvalidArgsError(fmt.Errorf("invalid --fail-on %q: expected critical, high, medium, low, or info", failOn))
			}

			svc := state.serviceFor(args[0])
			_, err := svc.StartScan(cmd.Context(), app.ScanRequest{
				Target:    args[0],
				Modules:   spec.modules,
				Exclude:   excludes,
				Offline:   offline,
				NoHistory: noHistory,
				FailOn:    findings.Severity(failOn),
			})
			if err != nil {
				return &ExitError{Code: ExitScanIncomplete, Err: err}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&format, "format", "text", "output format (text|json|sarif)")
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

func newFindingsCmd(_ *appState) *cobra.Command {
	var scanID, severity, format string
	cmd := &cobra.Command{
		Use:   "findings",
		Short: "Browse findings from the most recent scan or a selected scan ID (v0.2/v0.6)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if severity != "" && !findings.Severity(strings.ToLower(severity)).Valid() {
				return newInvalidArgsError(fmt.Errorf("invalid --severity %q", severity))
			}
			return &ExitError{Code: ExitUnavailable, Err: fmt.Errorf("findings storage is scheduled for v0.2/v0.6: %w", app.ErrNotImplemented)}
		},
	}
	cmd.Flags().StringVar(&scanID, "scan-id", "", "target scan identifier")
	cmd.Flags().StringVar(&severity, "severity", "", "filter by severity")
	cmd.Flags().StringVar(&format, "format", "text", "output format (text|json)")
	return cmd
}

func newHistoryCmd(_ *appState) *cobra.Command {
	var before string
	var yes bool

	historyCmd := &cobra.Command{
		Use:   "history",
		Short: "List saved local scan history (v0.6)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return &ExitError{Code: ExitUnavailable, Err: fmt.Errorf("SQLite scan history is scheduled for v0.6: %w", app.ErrNotImplemented)}
		},
	}

	clearCmd := &cobra.Command{
		Use:   "clear",
		Short: "Delete saved local scan history entries (v0.6/v0.7)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if !yes {
				return newInvalidArgsError(fmt.Errorf("destructive action requires --yes confirmation"))
			}
			return &ExitError{Code: ExitUnavailable, Err: fmt.Errorf("history clearing is scheduled for v0.6/v0.7: %w", app.ErrNotImplemented)}
		},
	}
	clearCmd.Flags().StringVar(&before, "before", "", "prune scans older than duration (e.g. 30d)")
	clearCmd.Flags().BoolVar(&yes, "yes", false, "confirm history deletion without prompt")

	historyCmd.AddCommand(clearCmd)
	return historyCmd
}

func newReportCmd(_ *appState) *cobra.Command {
	var format, outputPath, scanID string
	cmd := &cobra.Command{
		Use:   "report",
		Short: "Export a report from a selected or most recent scan (v0.2/v0.6/v0.7)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			format = strings.ToLower(strings.TrimSpace(format))
			if format != "json" && format != "html" && format != "sarif" {
				return newInvalidArgsError(fmt.Errorf("invalid --format %q: expected json, html, or sarif", format))
			}
			return &ExitError{Code: ExitUnavailable, Err: fmt.Errorf("report export is scheduled for v0.2/v0.6/v0.7: %w", app.ErrNotImplemented)}
		},
	}
	cmd.Flags().StringVar(&format, "format", "json", "report format (json|html|sarif)")
	cmd.Flags().StringVar(&outputPath, "output", "", "destination file path")
	cmd.Flags().StringVar(&scanID, "scan-id", "", "scan ID to export")
	return cmd
}

func newInitCmd(_ *appState) *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Scaffold a project .dvs.yaml configuration file (v0.7)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return &ExitError{Code: ExitUnavailable, Err: fmt.Errorf("dvs init is scheduled for v0.7: %w", app.ErrNotImplemented)}
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing .dvs.yaml")
	return cmd
}
