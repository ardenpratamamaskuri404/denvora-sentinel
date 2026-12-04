// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestValidatePublicIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.5.10",
		"192.168.1.50",
		"169.254.169.254",
		"100.64.0.5",
		"::1",
		"fe80::1",
		"fd00::1",
	}
	for _, raw := range blocked {
		ip := net.ParseIP(raw)
		if err := ValidatePublicIP(ip); !errors.Is(err, ErrBlockedPrivateIP) {
			t.Fatalf("expected IP %s to be blocked by SSRF guard, got %v", raw, err)
		}
	}

	allowed := []string{"93.184.216.34", "1.1.1.1", "2606:4700:4700::1111"}
	for _, raw := range allowed {
		ip := net.ParseIP(raw)
		if err := ValidatePublicIP(ip); err != nil {
			t.Fatalf("expected public IP %s to be allowed, got %v", raw, err)
		}
	}
}

func TestSafeHTTPClientBlocksLoopbackAndExcessiveRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	strictClient := NewSafeHTTPClient(2*time.Second, false, 5)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := strictClient.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected strict SSRF client to block loopback test server")
	}
	if !strings.Contains(err.Error(), "private, loopback") {
		t.Fatalf("expected SSRF error message, got %v", err)
	}

	// Test redirect cap when loopback is explicitly allowed for httptest.
	loopSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop", http.StatusFound)
	}))
	defer loopSrv.Close()

	testClient := NewSafeHTTPClient(2*time.Second, true, 3)
	loopReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, loopSrv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	loopResp, err := testClient.Do(loopReq)
	if err == nil {
		_ = loopResp.Body.Close()
		t.Fatal("expected redirect cap error")
	}
	if !strings.Contains(err.Error(), "redirect limit exceeded") {
		t.Fatalf("expected redirect limit error, got %v", err)
	}
}
