// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAnalyzeTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "https://")
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	t.Run("trusted loopback cert passes when RootCAs provided", func(t *testing.T) {
		target, _ := NormalizeTarget("127.0.0.1", KindDomain)
		res, list := AnalyzeTLS(context.Background(), target, TLSConfig{
			AddressOverride:      addr,
			RootCAs:              pool,
			AllowLoopbackForTest: true,
			Now:                  time.Now,
		})
		if res.Status != EnginePass || len(list) != 0 {
			t.Fatalf("expected trusted TLS PASS, got status=%s details=%v findings=%+v", res.Status, res.Details, list)
		}
	})

	t.Run("untrusted cert fails with DOM-TLS-INVALID-CERT", func(t *testing.T) {
		target, _ := NormalizeTarget("example.com", KindDomain)
		res, list := AnalyzeTLS(context.Background(), target, TLSConfig{
			AddressOverride:      addr,
			AllowLoopbackForTest: true,
		})
		if res.Status != EngineFail || len(list) != 1 || list[0].RuleID != "DOM-TLS-INVALID-CERT" {
			t.Fatalf("expected DOM-TLS-INVALID-CERT FAIL, got status=%s list=%+v", res.Status, list)
		}
	})

	t.Run("strict SSRF blocks loopback TLS probe", func(t *testing.T) {
		target, _ := NormalizeTarget("127.0.0.1", KindDomain)
		res, list := AnalyzeTLS(context.Background(), target, TLSConfig{
			AddressOverride:      addr,
			AllowLoopbackForTest: false,
		})
		if res.Status != EngineFail || len(list) != 1 || list[0].RuleID != "DOM-TLS-SSRF-BLOCKED" {
			t.Fatalf("expected DOM-TLS-SSRF-BLOCKED, got status=%s list=%+v", res.Status, list)
		}
	})
}
