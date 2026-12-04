// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdvisoryLookupOfflineAndVersionCompare(t *testing.T) {
	client, err := NewAdvisoryClient()
	if err != nil {
		t.Fatalf("NewAdvisoryClient failed: %v", err)
	}

	outcome := client.Lookup(context.Background(), []Dependency{
		{Ecosystem: EcosystemNpm, Name: "lodash", Version: "4.17.20"},
		{Ecosystem: EcosystemNpm, Name: "lodash", Version: "4.17.21"},
		{Ecosystem: EcosystemPyPI, Name: "pytest", Version: "8.3.4"},
	}, true)

	if outcome.LiveDataAvailable {
		t.Fatal("offline mode must report LiveDataAvailable=false")
	}
	if outcome.Source != "denvora-offline-snapshot" || outcome.Freshness == "" {
		t.Fatalf("unexpected offline metadata: %+v", outcome)
	}
	if len(outcome.Matches) != 1 || outcome.Matches[0].Advisory.ID != "GHSA-35jh-r3h4-6jhm" {
		t.Fatalf("expected 1 lodash advisory match, got %+v", outcome.Matches)
	}
}

func TestAdvisoryLookupOnlineMockedOSV(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GO-2022-1059"}]},{"vulns":[]}]}`))
		case "/v1/vulns/GO-2022-1059":
			_, _ = w.Write([]byte(`{
				"id": "GO-2022-1059",
				"summary": "DoS in golang.org/x/text",
				"details": "Crafted Accept-Language headers cause high CPU usage.",
				"database_specific": {"severity": "HIGH"},
				"references": [{"url": "https://osv.dev/vulnerability/GO-2022-1059"}],
				"affected": [{"ranges": [{"events": [{"fixed": "0.3.8"}]}]}]
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewAdvisoryClient()
	if err != nil {
		t.Fatal(err)
	}
	client.OSVBaseURL = srv.URL

	outcome := client.Lookup(context.Background(), []Dependency{
		{Ecosystem: EcosystemGo, Name: "golang.org/x/text", Version: "0.3.2"},
		{Ecosystem: EcosystemPyPI, Name: "pytest", Version: "8.3.4"},
	}, false)

	if !outcome.LiveDataAvailable || outcome.Source != "osv.dev" {
		t.Fatalf("expected LiveDataAvailable=true from osv.dev, got %+v", outcome)
	}
	if len(outcome.Matches) != 1 || outcome.Matches[0].Advisory.FixedVersion != "0.3.8" {
		t.Fatalf("expected 1 match with fixed 0.3.8, got %+v", outcome.Matches)
	}
}

func TestAdvisoryLookupNetworkFailureFallsBackHonest(t *testing.T) {
	client, err := NewAdvisoryClient()
	if err != nil {
		t.Fatal(err)
	}
	client.OSVBaseURL = "http://127.0.0.1:1" // closed port

	outcome := client.Lookup(context.Background(), []Dependency{
		{Ecosystem: EcosystemGo, Name: "golang.org/x/text", Version: "0.3.2"},
	}, false)

	if outcome.LiveDataAvailable {
		t.Fatal("failed online lookup must report LiveDataAvailable=false")
	}
	if !strings.Contains(outcome.UnavailableReason, "unavailable") {
		t.Fatalf("expected unavailable reason, got %q", outcome.UnavailableReason)
	}
	if len(outcome.Matches) != 1 {
		t.Fatalf("expected offline snapshot fallback match, got %+v", outcome.Matches)
	}
}
