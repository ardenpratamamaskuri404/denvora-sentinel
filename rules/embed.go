// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package rulesassets embeds Sentinel's built-in YAML detection rules so the
// compiled dvs binary remains self-contained without external runtime files.
package rulesassets

import _ "embed"

// SecretsYAML holds the embedded MVP secret detection rules catalog.
//
//go:embed secrets.yaml
var SecretsYAML []byte

// ConfigYAML holds the embedded Configuration Auditor rules catalog.
//
//go:embed config.yaml
var ConfigYAML []byte

// AdvisoriesYAML holds the embedded offline vulnerability advisory snapshot.
//
//go:embed advisories.yaml
var AdvisoriesYAML []byte

// CodeYAML holds the embedded Go, JS/TS, and Python heuristic code rules catalog.
//
//go:embed code.yaml
var CodeYAML []byte
