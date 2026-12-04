// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package version exposes build and runtime metadata for Denvora Sentinel.
package version

import (
	"fmt"
	"runtime"
	"runtime/debug"
)

// Build-time variables populated via -ldflags during release builds.
var (
	Version   = "0.0.0-dev"
	Commit    = "unknown"
	BuildDate = "unknown"
)

// Info describes the running dvs binary and Go toolchain metadata.
type Info struct {
	Version   string
	Commit    string
	BuildDate string
	GoVersion string
	OS        string
	Arch      string
}

// Current returns the resolved build and runtime version metadata.
func Current() Info {
	info := Info{
		Version:   Version,
		Commit:    Commit,
		BuildDate: BuildDate,
		GoVersion: runtime.Version(),
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
	}

	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				if info.Commit == "unknown" && s.Value != "" {
					if len(s.Value) > 12 {
						info.Commit = s.Value[:12]
					} else {
						info.Commit = s.Value
					}
				}
			case "vcs.time":
				if info.BuildDate == "unknown" && s.Value != "" {
					info.BuildDate = s.Value
				}
			}
		}
	}

	return info
}

// String renders a concise multi-line version summary for CLI output.
func (i Info) String() string {
	return fmt.Sprintf(
		"dvs version %s\ncommit: %s\nbuilt:  %s\ngo:     %s (%s/%s)",
		i.Version, i.Commit, i.BuildDate, i.GoVersion, i.OS, i.Arch,
	)
}
