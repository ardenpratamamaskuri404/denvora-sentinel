// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"errors"
	"net"
	"testing"
)

type mockDNSResolver struct {
	hosts map[string][]string
	mx    map[string][]*net.MX
	ns    map[string][]*net.NS
	txt   map[string][]string
}

func (m mockDNSResolver) LookupHost(_ context.Context, host string) ([]string, error) {
	if ips, ok := m.hosts[host]; ok {
		return ips, nil
	}
	return nil, errors.New("no such host")
}

func (m mockDNSResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	return m.mx[name], nil
}

func (m mockDNSResolver) LookupNS(_ context.Context, name string) ([]*net.NS, error) {
	return m.ns[name], nil
}

func (m mockDNSResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	return m.txt[name], nil
}

func TestAnalyzeDNS(t *testing.T) {
	t.Run("healthy public domain with SPF, DMARC, Cloudflare NS, Google MX", func(t *testing.T) {
		target, _ := NormalizeTarget("example.com", KindDomain)
		resolver := mockDNSResolver{
			hosts: map[string][]string{"example.com": {"93.184.216.34"}},
			ns:    map[string][]*net.NS{"example.com": {{Host: "elsa.ns.cloudflare.com."}}},
			mx:    map[string][]*net.MX{"example.com": {{Host: "aspmx.l.google.com."}}},
			txt: map[string][]string{
				"example.com":        {"v=spf1 include:_spf.google.com -all"},
				"_dmarc.example.com": {"v=DMARC1; p=reject;"},
			},
		}
		out := AnalyzeDNS(context.Background(), target, resolver)
		if out.Result.Status != EnginePass || len(out.Findings) != 0 {
			t.Fatalf("expected clean DNS pass, got status=%s findings=%+v", out.Result.Status, out.Findings)
		}
		if len(out.Tech) != 2 {
			t.Fatalf("expected 2 infra tech clues (NS+MX), got %+v", out.Tech)
		}
	})

	t.Run("private IP resolution fails SSRF DNS check", func(t *testing.T) {
		target, _ := NormalizeTarget("internal.example.com", KindDomain)
		resolver := mockDNSResolver{
			hosts: map[string][]string{"internal.example.com": {"10.0.0.42"}},
		}
		out := AnalyzeDNS(context.Background(), target, resolver)
		if out.Result.Status != EngineFail {
			t.Fatalf("expected FAIL for private IP resolution, got %s", out.Result.Status)
		}
		if len(out.Findings) == 0 || out.Findings[0].RuleID != "DOM-DNS-PRIVATE-IP" {
			t.Fatalf("expected DOM-DNS-PRIVATE-IP finding, got %+v", out.Findings)
		}
	})

	t.Run("missing SPF and permissive DMARC notice", func(t *testing.T) {
		target, _ := NormalizeTarget("newsite.example", KindDomain)
		resolver := mockDNSResolver{
			hosts: map[string][]string{"newsite.example": {"93.184.216.34"}},
			txt: map[string][]string{
				"newsite.example": {"v=spf1 +all"},
			},
		}
		out := AnalyzeDNS(context.Background(), target, resolver)
		if out.Result.Status != EngineWarn {
			t.Fatalf("expected WARN for +all SPF and missing DMARC, got %s", out.Result.Status)
		}
	})

	t.Run("www subdomain inherits parent SPF and DMARC posture", func(t *testing.T) {
		target, _ := NormalizeTarget("www.company.example", KindDomain)
		resolver := mockDNSResolver{
			hosts: map[string][]string{"www.company.example": {"93.184.216.34"}},
			ns:    map[string][]*net.NS{"company.example": {{Host: "elsa.ns.cloudflare.com."}}},
			txt: map[string][]string{
				"company.example":        {"v=spf1 -all"},
				"_dmarc.company.example": {"v=DMARC1; p=reject;"},
			},
		}
		out := AnalyzeDNS(context.Background(), target, resolver)
		if out.Result.Status != EnginePass || len(out.Findings) != 0 {
			t.Fatalf("expected parent SPF/DMARC inheritance PASS, got status=%s findings=%+v", out.Result.Status, out.Findings)
		}
	})
}
