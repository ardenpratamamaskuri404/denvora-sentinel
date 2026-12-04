// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package cli implements the Denvora Sentinel Cobra command tree and exit codes.
package cli

import (
	"errors"
	"fmt"
)

// Documented CLI exit codes per docs/CLI-SPECIFICATION.md.
const (
	ExitOK             = 0
	ExitGeneralError   = 1
	ExitInvalidArgs    = 2
	ExitThreshold      = 3
	ExitScanIncomplete = 4
	ExitUnavailable    = 5
)

// ExitError wraps an error with a documented CLI process exit code.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("exit code %d", e.Code)
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error {
	return e.Err
}

// ExitCode extracts the documented process exit code from err.
func ExitCode(err error) int {
	if err == nil {
		return ExitOK
	}
	var ee *ExitError
	if errors.As(err, &ee) && ee.Code != 0 {
		return ee.Code
	}
	return ExitGeneralError
}

func newInvalidArgsError(err error) error {
	if err == nil {
		return nil
	}
	return &ExitError{Code: ExitInvalidArgs, Err: err}
}
