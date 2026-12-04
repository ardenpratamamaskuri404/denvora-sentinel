// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Command dvs is the CLI entry point for Denvora Sentinel.
package main

import (
	"fmt"
	"os"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/cli"
)

func main() {
	if err := cli.Execute(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(cli.ExitCode(err))
	}
}
