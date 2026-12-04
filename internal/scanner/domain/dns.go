// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
)

// DNSResolver abstracts DNS record lookups so tests can inject deterministic fixtures.
type DNSResolver interface {
	LookupHost(ctx context.Context, host string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

type netDNSResolver struct{}

func (netDNSResolver) LookupHost(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, host)
}

func (netDNSResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	return net.DefaultResolver.LookupMX(ctx, name)
}

func (netDNSResolver) LookupNS(ctx context.Context, name string) ([]*net.NS, error) {
	return net.DefaultResolver.LookupNS(ctx, name)
}

func (netDNSResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return net.DefaultResolver.LookupTXT(ctx, name)
}

// DNSOutcome packages the DNS engine result, findings, resolved IPs, and passive infra clues.
type DNSOutcome struct {
	Result      EngineResult
	Findings    []findings.Finding
	ResolvedIPs []string
	Tech        []TechSignature
}

// AnalyzeDNS inspects A/AAAA, MX, NS, SPF, and DMARC records passively.
func AnalyzeDNS(ctx context.Context, target Target, resolver DNSResolver) DNSOutcome {
	start := time.Now()
	if resolver == nil {
		resolver = netDNSResolver{}
	}

	out := DNSOutcome{}
	var details []string
	impact := 0

	if ip := net.ParseIP(target.Host); ip != nil {
		out.ResolvedIPs = []string{ip.String()}
		if err := ValidatePublicIP(ip); err != nil {
			impact += 30
			out.Findings = append(out.Findings, newDomainFinding(
				"DOM-DNS-PRIVATE-IP",
				target.Raw,
				"Target IP belongs to a private, loopback, or link-local range",
				"Opening links pointing directly to internal or metadata IPs poses an SSRF or local-network exposure risk.",
				findings.SeverityHigh,
				findings.ConfidenceHigh,
				"ip="+ip.String(),
				"Block links targeting internal, loopback, or cloud metadata addresses.",
			))
			details = append(details, "IP validation failed: "+err.Error())
			out.Result = EngineResult{
				Name:        EngineDNS,
				Status:      EngineFail,
				ScoreImpact: impact,
				Summary:     "Target IP is restricted/non-public",
				Details:     details,
				DurationMs:  time.Since(start).Milliseconds(),
			}
			return out
		}
		out.Result = EngineResult{
			Name:       EngineDNS,
			Status:     EnginePass,
			Summary:    "Raw public IP target (DNS lookup skipped)",
			Details:    []string{"ip=" + ip.String()},
			DurationMs: time.Since(start).Milliseconds(),
		}
		return out
	}

	ips, hostErr := resolver.LookupHost(ctx, target.Host)
	if hostErr != nil || len(ips) == 0 {
		msg := "no A/AAAA records resolved"
		if hostErr != nil {
			msg = hostErr.Error()
		}
		out.Result = EngineResult{
			Name:        EngineDNS,
			Status:      EngineFail,
			ScoreImpact: 25,
			Summary:     "Domain failed DNS host resolution",
			Details:     []string{msg},
			DurationMs:  time.Since(start).Milliseconds(),
		}
		out.Findings = append(out.Findings, newDomainFinding(
			"DOM-DNS-UNRESOLVED",
			target.Raw,
			"Domain does not resolve to an A/AAAA address",
			"Domains without active DNS A/AAAA records cannot be safely verified and may indicate typoed, sinkholed, or inactive infrastructure.",
			findings.SeverityMedium,
			findings.ConfidenceMedium,
			msg,
			"Verify spelling or check DNS availability before opening.",
		))
		return out
	}

	out.ResolvedIPs = ips
	details = append(details, fmt.Sprintf("A/AAAA: %s", strings.Join(ips, ", ")))
	for _, rawIP := range ips {
		ip := net.ParseIP(rawIP)
		if err := ValidatePublicIP(ip); err != nil {
			impact += 35
			details = append(details, "Private/internal resolution: "+rawIP)
			out.Findings = append(out.Findings, newDomainFinding(
				"DOM-DNS-PRIVATE-IP",
				target.Raw,
				"Domain resolves to a private, loopback, or link-local IP address",
				"Public hostnames resolving to private or metadata IP addresses indicate DNS rebinding or internal-network exposure.",
				findings.SeverityHigh,
				findings.ConfidenceHigh,
				"resolved_ip="+rawIP,
				"Do not open or proxy requests to domains resolving to non-public IP addresses.",
			))
			break
		}
	}

	parentHost := ""
	if strings.HasPrefix(target.Host, "www.") {
		parentHost = strings.TrimPrefix(target.Host, "www.")
	}

	nsRecords, nsErr := resolver.LookupNS(ctx, target.Host)
	if (nsErr != nil || len(nsRecords) == 0) && parentHost != "" {
		nsRecords, nsErr = resolver.LookupNS(ctx, parentHost)
	}
	if nsErr == nil && len(nsRecords) > 0 {
		nsHosts := make([]string, 0, len(nsRecords))
		for _, ns := range nsRecords {
			h := strings.TrimSuffix(strings.ToLower(ns.Host), ".")
			if h != "" {
				nsHosts = append(nsHosts, h)
			}
		}
		if len(nsHosts) > 0 {
			details = append(details, "NS: "+strings.Join(nsHosts, ", "))
			out.Tech = append(out.Tech, detectNSProviders(nsHosts)...)
		}
	}

	mxRecords, mxErr := resolver.LookupMX(ctx, target.Host)
	if (mxErr != nil || len(mxRecords) == 0) && parentHost != "" {
		mxRecords, mxErr = resolver.LookupMX(ctx, parentHost)
	}
	if mxErr == nil && len(mxRecords) > 0 {
		mxHosts := make([]string, 0, len(mxRecords))
		for _, mx := range mxRecords {
			h := strings.TrimSuffix(strings.ToLower(mx.Host), ".")
			if h != "" {
				mxHosts = append(mxHosts, h)
			}
		}
		if len(mxHosts) > 0 {
			details = append(details, "MX: "+strings.Join(mxHosts, ", "))
			out.Tech = append(out.Tech, detectMXProviders(mxHosts)...)
		}
	}

	txtRecords, txtErr := resolver.LookupTXT(ctx, target.Host)
	spfFound := false
	spfPermissive := false
	checkSPF := func(recs []string, labelSuffix string) {
		for _, rec := range recs {
			lower := strings.ToLower(strings.TrimSpace(rec))
			if strings.HasPrefix(lower, "v=spf1") {
				spfFound = true
				details = append(details, "SPF"+labelSuffix+": "+rec)
				if strings.Contains(lower, "+all") {
					spfPermissive = true
				}
			}
		}
	}
	if txtErr == nil {
		checkSPF(txtRecords, "")
	}
	if !spfFound && parentHost != "" {
		if parentTXT, pErr := resolver.LookupTXT(ctx, parentHost); pErr == nil {
			checkSPF(parentTXT, " ("+parentHost+")")
		}
	}

	if spfPermissive {
		impact += 15
		out.Findings = append(out.Findings, newDomainFinding(
			"DOM-DNS-SPF-PERMISSIVE",
			target.Raw,
			"Domain SPF record uses '+all' (allows any sender)",
			"An SPF policy ending in '+all' effectively authorizes arbitrary servers to send email for this domain.",
			findings.SeverityMedium,
			findings.ConfidenceHigh,
			"spf=+all",
			"Replace '+all' with '~all' or '-all' in the domain's SPF TXT record.",
		))
	} else if !spfFound {
		impact += 5
		details = append(details, "SPF: missing")
		out.Findings = append(out.Findings, newDomainFinding(
			"DOM-DNS-NO-SPF",
			target.Raw,
			"Domain lacks an SPF (v=spf1) email authentication record",
			"Domains without SPF records lack basic sender validation and are frequently observed on throwaway or unmaintained domains.",
			findings.SeverityLow,
			findings.ConfidenceMedium,
			"spf=missing",
			"Verify domain legitimacy through RDAP age and TLS posture.",
		))
	}

	dmarcRecords, dmarcErr := resolver.LookupTXT(ctx, "_dmarc."+target.Host)
	dmarcFound := false
	checkDMARC := func(recs []string, labelSuffix string) {
		for _, rec := range recs {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(rec)), "v=dmarc1") {
				dmarcFound = true
				details = append(details, "DMARC"+labelSuffix+": "+rec)
				break
			}
		}
	}
	if dmarcErr == nil {
		checkDMARC(dmarcRecords, "")
	}
	if !dmarcFound && parentHost != "" {
		if pDMARC, pErr := resolver.LookupTXT(ctx, "_dmarc."+parentHost); pErr == nil {
			checkDMARC(pDMARC, " (_dmarc."+parentHost+")")
		}
	}
	if !dmarcFound {
		impact += 5
		details = append(details, "DMARC: missing")
		out.Findings = append(out.Findings, newDomainFinding(
			"DOM-DNS-NO-DMARC",
			target.Raw,
			"Domain lacks a DMARC policy (_dmarc TXT record)",
			"Absence of a DMARC policy weakens anti-spoofing posture for the domain.",
			findings.SeverityInfo,
			findings.ConfidenceMedium,
			"_dmarc=missing",
			"Confirm domain ownership if evaluating email links from this domain.",
		))
	}

	status := EnginePass
	summary := fmt.Sprintf("Resolved %d IP(s); SPF/DMARC posture verified", len(ips))
	if impact >= 25 {
		status = EngineFail
		summary = "Critical DNS/IP safety risk detected"
	} else if len(out.Findings) > 0 {
		status = EngineWarn
		summary = fmt.Sprintf("Resolved %d IP(s) with %d DNS/mail posture notice(s)", len(ips), len(out.Findings))
	}

	out.Result = EngineResult{
		Name:        EngineDNS,
		Status:      status,
		ScoreImpact: impact,
		Summary:     summary,
		Details:     details,
		DurationMs:  time.Since(start).Milliseconds(),
	}
	return out
}

func detectNSProviders(hosts []string) []TechSignature {
	patterns := []struct {
		substr string
		name   string
	}{
		{"cloudflare.com", "Cloudflare DNS"},
		{"awsdns", "AWS Route 53"},
		{"googledomains.com", "Google Cloud DNS"},
		{"azure-dns", "Azure DNS"},
		{"vercel-dns.com", "Vercel DNS"},
		{"netlify.com", "Netlify DNS"},
		{"registrar-servers.com", "Namecheap DNS"},
	}
	return matchInfraHosts(hosts, "DNS Provider", "NS record: ", patterns)
}

func detectMXProviders(hosts []string) []TechSignature {
	patterns := []struct {
		substr string
		name   string
	}{
		{"google.com", "Google Workspace Mail"},
		{"googlemail.com", "Google Workspace Mail"},
		{"protection.outlook.com", "Microsoft 365 Mail"},
		{"pphosted.com", "Proofpoint"},
		{"mimecast.com", "Mimecast"},
		{"zoho.", "Zoho Mail"},
		{"protonmail.ch", "Proton Mail"},
	}
	return matchInfraHosts(hosts, "Email Infrastructure", "MX record: ", patterns)
}

func matchInfraHosts(hosts []string, category, prefix string, patterns []struct{ substr, name string }) []TechSignature {
	seen := make(map[string]bool)
	var out []TechSignature
	for _, host := range hosts {
		for _, p := range patterns {
			if strings.Contains(host, p.substr) && !seen[p.name] {
				seen[p.name] = true
				out = append(out, TechSignature{
					Name:       p.name,
					Category:   category,
					Evidence:   prefix + host,
					Confidence: "high",
				})
			}
		}
	}
	return out
}

func newDomainFinding(ruleID, targetRaw, title, desc string, sev findings.Severity, conf findings.Confidence, evidence, remediation string) findings.Finding {
	return findings.Finding{
		ID:          findings.NewID(ruleID, targetRaw, 0, evidence),
		RuleID:      ruleID,
		Module:      "domain",
		Title:       title,
		Description: desc,
		Severity:    sev,
		Confidence:  conf,
		Path:        targetRaw,
		Line:        0,
		Evidence:    evidence,
		Remediation: remediation,
	}
}
