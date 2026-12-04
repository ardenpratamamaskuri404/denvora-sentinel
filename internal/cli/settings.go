// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

func newSettingsCmd(state *appState) *cobra.Command {
	return &cobra.Command{
		Use:   "settings",
		Short: "Print active Sentinel configuration path and non-secret settings",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg := state.loaded.Config
			src := state.loaded.ConfigPath
			if src == "" {
				src = "(built-in defaults)"
			}
			failOn := cfg.Output.FailOn
			if failOn == "" {
				failOn = "(disabled)"
			}

			_, err := fmt.Fprintf(
				cmd.OutOrStdout(),
				"config_source: %s\nversion: %d\nscan.max_file_size_bytes: %d\nscan.follow_symlinks: %t\nscan.offline: %t\nhistory.enabled: %t\nhistory.retention_days: %d\noutput.format: %s\noutput.no_color: %t\noutput.fail_on: %s\nallowlist.paths: %d\nallowlist.rules: %d\n",
				src,
				cfg.Version,
				cfg.Scan.MaxFileSizeBytes,
				cfg.Scan.FollowSymlinks,
				cfg.Scan.Offline,
				cfg.History.Enabled,
				cfg.History.RetentionDays,
				cfg.Output.Format,
				cfg.Output.NoColor,
				failOn,
				len(cfg.Allowlist.Paths),
				len(cfg.Allowlist.Rules),
			)
			return err
		},
	}
}
