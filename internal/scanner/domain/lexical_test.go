// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package domain

import "testing"

func TestNormalizeTarget(t *testing.T) {
	dom, err := NormalizeTarget("Example.COM.", KindDomain)
	if err != nil {
		t.Fatalf("expected valid domain, got %v", err)
	}
	if dom.Host != "example.com" || dom.ProbeURL != "https://example.com" {
		t.Fatalf("unexpected normalized domain: %+v", dom)
	}

	if _, err := NormalizeTarget("https://example.com/path", KindDomain); err == nil {
		t.Fatal("expected domain mode to reject URL with scheme/path")
	}
	if _, err := NormalizeTarget("javascript:alert(1)", KindURL); err == nil {
		t.Fatal("expected non-http scheme to be rejected")
	}

	u, err := NormalizeTarget("http://app.example.com:8080/login?next=home", KindURL)
	if err != nil {
		t.Fatalf("expected valid URL, got %v", err)
	}
	if u.Host != "app.example.com" || u.Port != "8080" || u.Scheme != "http" {
		t.Fatalf("unexpected normalized URL: %+v", u)
	}
}

func TestAnalyzeLexical(t *testing.T) {
	t.Run("clean official brand domain passes", func(t *testing.T) {
		target, err := NormalizeTarget("github.com", KindDomain)
		if err != nil {
			t.Fatal(err)
		}
		res, list := AnalyzeLexical(target)
		if res.Status != EnginePass || len(list) != 0 {
			t.Fatalf("expected clean domain pass, got status=%s findings=%d", res.Status, len(list))
		}
	})

	t.Run("userinfo deception and http fail", func(t *testing.T) {
		target, err := NormalizeTarget("http://google.com@evil-login.xyz/signin", KindURL)
		if err != nil {
			t.Fatal(err)
		}
		res, list := AnalyzeLexical(target)
		if res.Status != EngineFail {
			t.Fatalf("expected FAIL verdict for userinfo+http+tld, got %s", res.Status)
		}
		if len(list) < 3 {
			t.Fatalf("expected multiple findings, got %d", len(list))
		}
	})

	t.Run("typosquat and punycode detected", func(t *testing.T) {
		typoTarget, err := NormalizeTarget("paypa1.com", KindDomain)
		if err != nil {
			t.Fatal(err)
		}
		res, list := AnalyzeLexical(typoTarget)
		if res.Status != EngineFail || len(list) == 0 || list[0].RuleID != "DOM-LEX-TYPOSQUAT" {
			t.Fatalf("expected DOM-LEX-TYPOSQUAT fail, got status=%s list=%+v", res.Status, list)
		}

		punyTarget, err := NormalizeTarget("xn--pple-43d.com", KindDomain)
		if err != nil {
			t.Fatal(err)
		}
		_, punyList := AnalyzeLexical(punyTarget)
		if len(punyList) == 0 || punyList[0].RuleID != "DOM-LEX-PUNYCODE" {
			t.Fatalf("expected DOM-LEX-PUNYCODE, got %+v", punyList)
		}
	})

	t.Run("mixed cyrillic homograph detected", func(t *testing.T) {
		target, err := NormalizeTarget("g\u043eogle.com", KindDomain)
		if err != nil {
			t.Fatal(err)
		}
		res, list := AnalyzeLexical(target)
		if res.Status != EngineFail {
			t.Fatalf("expected FAIL for cyrillic homograph, got %s", res.Status)
		}
		found := false
		for _, f := range list {
			if f.RuleID == "DOM-LEX-UNICODE-HOMOGRAPH" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected DOM-LEX-UNICODE-HOMOGRAPH in findings: %+v", list)
		}
	})

	t.Run("raw ip literal flagged", func(t *testing.T) {
		target, err := NormalizeTarget("198.51.100.10", KindDomain)
		if err != nil {
			t.Fatal(err)
		}
		_, list := AnalyzeLexical(target)
		if len(list) == 0 || list[0].RuleID != "DOM-LEX-IP-LITERAL" {
			t.Fatalf("expected DOM-LEX-IP-LITERAL, got %+v", list)
		}
	})
}
