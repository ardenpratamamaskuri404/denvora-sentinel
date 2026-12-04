// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package version

import (
	"runtime"
	"strings"
	"testing"
)

func TestCurrentAndString(t *testing.T) {
	info := Current()
	if info.Version == "" {
		t.Fatal("expected non-empty Version")
	}
	if info.GoVersion != runtime.Version() {
		t.Fatalf("expected GoVersion %q, got %q", runtime.Version(), info.GoVersion)
	}
	out := info.String()
	for _, want := range []string{"dvs version", "commit:", "built:", "go:"} {
		if !strings.Contains(out, want) {
			t.Fatalf("version string %q missing %q", out, want)
		}
	}
}
