// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"io"
	"os"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/version"
	"github.com/spf13/cobra"
)

// RootOptions allows tests to inject I/O streams and environment lookups cleanly.
type RootOptions struct {
	Out            io.Writer
	Err            io.Writer
	WorkDir        string
	UserConfigPath string
	EnvLookup      func(string) (string, bool)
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

// Execute runs the root dvs command against standard OS streams and returns any error.
func Execute(args []string, stdout, stderr io.Writer) error {
	cmd := NewRootCmd(RootOptions{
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
	if opts.Out == nil {
		opts.Out = os.Stdout
	}
	if opts.Err == nil {
		opts.Err = os.Stderr
	}

	state := &appState{opts: opts}

	root := &cobra.Command{
		Use:           "dvs",
		Short:         "Denvora Sentinel — Inspect. Understand. Secure.",
		Long:          "Denvora Sentinel (dvs) is a CLI-first local application security toolkit.\nRun direct inspection commands or view available subcommands below.",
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
			// Phase 0 default behavior: display concise CLI help until TUI lands in v0.1.
			return cmd.Help()
		},
	}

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
	)

	return root
}
