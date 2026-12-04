// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"io"
	"os"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/app"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/tui/model"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/version"
	"github.com/mattn/go-isatty"
	"github.com/spf13/cobra"
)

// RootOptions allows tests to inject I/O streams, TTY detection, and env lookups.
type RootOptions struct {
	In             io.Reader
	Out            io.Writer
	Err            io.Writer
	WorkDir        string
	UserConfigPath string
	EnvLookup      func(string) (string, bool)
	IsTTY          func() bool
	ServiceFactory func(target string, cfg config.Result) app.Service
	RunTUI         func(cmd *cobra.Command, svc app.Service, cfg config.Result) error
}

type appState struct {
	opts        RootOptions
	configPath  string
	noColor     bool
	verbose     bool
	quiet       bool
	showVersion bool
	loaded      config.Result
}

func (s *appState) serviceFor(target string) (app.Service, error) {
	if s.opts.ServiceFactory != nil {
		return s.opts.ServiceFactory(target, s.loaded), nil
	}
	return app.NewLocalService(target, s.loaded)
}

// Execute runs the root dvs command against standard OS streams and returns any error.
func Execute(args []string, stdout, stderr io.Writer) error {
	cmd := NewRootCmd(RootOptions{
		In:  os.Stdin,
		Out: stdout,
		Err: stderr,
	})
	cmd.SetArgs(args)
	if err := cmd.Execute(); err != nil {
		// Map Cobra flag/argument validation errors to documented exit code 2.
		if ExitCode(err) == ExitGeneralError {
			return newInvalidArgsError(err)
		}
		return err
	}
	return nil
}

// NewRootCmd constructs the configured Cobra root command for dvs.
func NewRootCmd(opts RootOptions) *cobra.Command {
	if opts.In == nil {
		opts.In = os.Stdin
	}
	if opts.Out == nil {
		opts.Out = os.Stdout
	}
	if opts.Err == nil {
		opts.Err = os.Stderr
	}
	if opts.IsTTY == nil {
		opts.IsTTY = defaultIsTTY
	}

	state := &appState{opts: opts}

	root := &cobra.Command{
		Use:   "dvs",
		Short: "Denvora Sentinel — Inspect. Understand. Secure.",
		Long: "Denvora Sentinel (dvs) is a CLI-first local application security & threat toolkit.\n" +
			"Run `dvs` in a terminal to open the interactive TUI dashboard, or use direct commands:\n\n" +
			"  dvs check <path|domain|url>   Auto-detect target and run security checks\n" +
			"  dvs scan <path>               Scan repo for secrets, configs, deps, and Go AST code bugs\n" +
			"  dvs domain <host>             Assess domain/URL phishing, TLS, DNS, and Threat-Intel IOCs\n" +
			"  dvs sbom <path>               Generate CycloneDX 1.5 or SPDX 2.3 JSON SBOM\n" +
			"  dvs update [--check]          Self-update dvs cleanly to the latest verified release\n\n" +
			"Scope Notice: Scan only repositories, systems, and domains you own or are authorized to inspect.\n" +
			"Adjust scope anytime via .dvsignore, --exclude, --max-file-size, or --offline.",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			if state.verbose && state.quiet {
				return newInvalidArgsError(fmt.Errorf("--verbose and --quiet cannot be used together"))
			}

			var ov config.Overrides
			if cmd.Flags().Changed("no-color") {
				v := state.noColor
				ov.NoColor = &v
			}

			res, err := config.Load(config.LoadOptions{
				ExplicitPath:   state.configPath,
				WorkDir:        opts.WorkDir,
				UserConfigPath: opts.UserConfigPath,
				Overrides:      ov,
				EnvLookup:      opts.EnvLookup,
			})
			if err != nil {
				return newInvalidArgsError(err)
			}
			state.loaded = res
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if state.showVersion {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), version.Current().String())
				return err
			}
			if opts.IsTTY() {
				svc, err := state.serviceFor(".")
				if err != nil {
					return err
				}
				if opts.RunTUI != nil {
					return opts.RunTUI(cmd, svc, state.loaded)
				}
				return model.Run(cmd.Context(), svc, version.Current().Version, state.loaded.Config.Output.NoColor, opts.In, opts.Out)
			}
			return cmd.Help()
		},
	}

	root.SetIn(opts.In)
	root.SetOut(opts.Out)
	root.SetErr(opts.Err)

	pf := root.PersistentFlags()
	pf.StringVar(&state.configPath, "config", "", "use explicit Sentinel config file (.dvs.yaml)")
	pf.BoolVar(&state.noColor, "no-color", false, "disable ANSI colors (also respects NO_COLOR)")
	pf.BoolVar(&state.verbose, "verbose", false, "show diagnostic details")
	pf.BoolVar(&state.quiet, "quiet", false, "minimize non-essential output")

	root.Flags().BoolVarP(&state.showVersion, "version", "v", false, "show version information")

	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return newInvalidArgsError(err)
	})

	root.AddCommand(
		newVersionCmd(),
		newSettingsCmd(state),
		newRulesCmd(state),
		newCheckCmd(state),
		newScanCmd(state),
		newSecretsCmd(state),
		newAuditConfigCmd(state),
		newDepsCmd(state),
		newCodeCmd(state),
		newGitHistoryCmd(state),
		newDomainCmd(state),
		newURLCmd(state),
		newSBOMCmd(state),
		newFindingsCmd(state),
		newHistoryCmd(state),
		newReportCmd(state),
		newInitCmd(state),
		newUpdateCmd(),
	)

	return root
}

func defaultIsTTY() bool {
	inFd := os.Stdin.Fd()
	outFd := os.Stdout.Fd()
	return (isatty.IsTerminal(inFd) || isatty.IsCygwinTerminal(inFd)) &&
		(isatty.IsTerminal(outFd) || isatty.IsCygwinTerminal(outFd))
}
