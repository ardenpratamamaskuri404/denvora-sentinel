// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package main

import "fmt"

// Clean Go fixture containing no secrets or false positives.
func main() {
	certMarker := "-----BEGIN CERTIFICATE-----"
	sampleID := "550e8400-e29b-41d4-a716-446655440000"
	fmt.Println(certMarker, sampleID)
}
