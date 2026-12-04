// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAnalyzeRDAP(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

	t.Run("mature domain passes", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/rdap+json")
			_, _ = w.Write([]byte(`{
				"ldhName":"example.com",
				"status":["client transfer prohibited"],
				"events":[
					{"eventAction":"registration","eventDate":"2020-01-15T00:00:00Z"},
					{"eventAction":"expiration","eventDate":"2028-01-15T00:00:00Z"}
				],
				"entities":[
					{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Example Registrar LLC"]]]}
				]
			}`))
		}))
		defer srv.Close()

		target, _ := NormalizeTarget("app.example.com", KindDomain)
		res, list := AnalyzeRDAP(context.Background(), target, RDAPConfig{
			BaseURL:    srv.URL,
			HTTPClient: srv.Client(),
			Now:        func() time.Time { return now },
		})
		if res.Status != EnginePass || len(list) != 0 {
			t.Fatalf("expected mature domain PASS, got status=%s findings=%+v", res.Status, list)
		}
	})

	t.Run("newly registered domain (<30 days) fails", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{
				"ldhName":"fresh-drop.xyz",
				"events":[{"eventAction":"registration","eventDate":"2026-11-25T00:00:00Z"}]
			}`))
		}))
		defer srv.Close()

		target, _ := NormalizeTarget("fresh-drop.xyz", KindDomain)
		res, list := AnalyzeRDAP(context.Background(), target, RDAPConfig{
			BaseURL:    srv.URL,
			HTTPClient: srv.Client(),
			Now:        func() time.Time { return now },
		})
		if res.Status != EngineFail || len(list) != 1 || list[0].RuleID != "DOM-RDAP-NEW-DOMAIN" {
			t.Fatalf("expected DOM-RDAP-NEW-DOMAIN FAIL, got status=%s list=%+v", res.Status, list)
		}
	})
}
