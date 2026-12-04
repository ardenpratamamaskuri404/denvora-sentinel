// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAnalyzeThreatIntelFlagsMaliciousAndPassesCleanHost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.Form.Get("host") {
		case "malware.example":
			_, _ = w.Write([]byte(`{"query_status":"ok","urlhaus_reference":"https://urlhaus.abuse.ch/host/malware.example/","urls":[{"url_status":"online","threat":"malware_download"}]}`))
		default:
			_, _ = w.Write([]byte(`{"query_status":"no_results"}`))
		}
	}))
	defer srv.Close()

	malTarget, err := NormalizeTarget("malware.example", KindDomain)
	if err != nil {
		t.Fatal(err)
	}
	res, list := AnalyzeThreatIntel(context.Background(), malTarget, ThreatIntelConfig{
		HTTPClient: srv.Client(),
		Endpoint:   srv.URL,
	})
	if res.Status != EngineFail || len(list) != 1 || list[0].RuleID != "DOM-INTEL-001" {
		t.Fatalf("expected DOM-INTEL-001 failure for malware.example, got status=%s findings=%+v", res.Status, list)
	}

	cleanTarget, err := NormalizeTarget("clean.example", KindDomain)
	if err != nil {
		t.Fatal(err)
	}
	res, list = AnalyzeThreatIntel(context.Background(), cleanTarget, ThreatIntelConfig{
		HTTPClient: srv.Client(),
		Endpoint:   srv.URL,
	})
	if res.Status != EnginePass || len(list) != 0 {
		t.Fatalf("expected PASS with 0 findings for clean.example, got status=%s findings=%+v", res.Status, list)
	}
}

func TestAnalyzeThreatIntelCloudflareDoHSinkhole(t *testing.T) {
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.URL.Query().Get("name")
		w.Header().Set("Content-Type", "application/dns-json")
		if name == "malware.testcategory.com" {
			_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"name":"malware.testcategory.com","type":1,"data":"0.0.0.0"}],"Comment":["EDE(16): Censored"]}`))
			return
		}
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"name":"clean.example","type":1,"data":"93.184.216.34"}]}`))
	}))
	defer dohSrv.Close()

	badTarget, _ := NormalizeTarget("malware.testcategory.com", KindDomain)
	res, list := AnalyzeThreatIntel(context.Background(), badTarget, ThreatIntelConfig{
		HTTPClient:  dohSrv.Client(),
		DoHEndpoint: dohSrv.URL,
	})
	if res.Status != EngineFail || len(list) != 1 || list[0].RuleID != "DOM-INTEL-001" {
		t.Fatalf("expected Cloudflare DoH block to trigger DOM-INTEL-001, got status=%s findings=%+v", res.Status, list)
	}

	okTarget, _ := NormalizeTarget("clean.example", KindDomain)
	res, list = AnalyzeThreatIntel(context.Background(), okTarget, ThreatIntelConfig{
		HTTPClient:  dohSrv.Client(),
		DoHEndpoint: dohSrv.URL,
	})
	if res.Status != EnginePass || len(list) != 0 {
		t.Fatalf("expected clean DoH pass, got status=%s findings=%+v", res.Status, list)
	}
}
