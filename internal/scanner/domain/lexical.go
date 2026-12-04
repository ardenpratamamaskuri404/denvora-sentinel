// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"fmt"
	"net"
	"strings"
	"time"
	"unicode"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
)

var highRiskTLDs = map[string]bool{
	"zip":   true,
	"mov":   true,
	"tk":    true,
	"ml":    true,
	"ga":    true,
	"cf":    true,
	"gq":    true,
	"top":   true,
	"xyz":   true,
	"click": true,
	"cam":   true,
	"loan":  true,
	"work":  true,
	"rest":  true,
}

var protectedBrandTargets = []struct {
	name   string
	domain string
}{
	{name: "google", domain: "google.com"},
	{name: "github", domain: "github.com"},
	{name: "microsoft", domain: "microsoft.com"},
	{name: "apple", domain: "apple.com"},
	{name: "amazon", domain: "amazon.com"},
	{name: "paypal", domain: "paypal.com"},
	{name: "cloudflare", domain: "cloudflare.com"},
	{name: "discord", domain: "discord.com"},
	{name: "openai", domain: "openai.com"},
	{name: "anthropic", domain: "anthropic.com"},
	{name: "metamask", domain: "metamask.io"},
	{name: "bca", domain: "bca.co.id"},
	{name: "mandiri", domain: "bankmandiri.co.id"},
	{name: "bri", domain: "bri.co.id"},
	{name: "bni", domain: "bni.co.id"},
	{name: "tokopedia", domain: "tokopedia.com"},
	{name: "shopee", domain: "shopee.co.id"},
	{name: "gojek", domain: "gojek.com"},
}

var phishingActionKeywords = []string{
	"login",
	"signin",
	"verify",
	"verification",
	"secure",
	"account",
	"update",
	"wallet",
	"confirm",
	"suspend",
	"unlock",
	"auth",
}

// AnalyzeLexical performs completely offline lexical, homograph, typosquatting,
// and URL deception checks on a normalized target.
func AnalyzeLexical(target Target) (EngineResult, []findings.Finding) {
	start := time.Now()
	var list []findings.Finding
	var details []string
	impact := 0

	addFinding := func(ruleID, title, desc string, sev findings.Severity, conf findings.Confidence, evidence, remediation string, weight int) {
		impact += weight
		details = append(details, fmt.Sprintf("[%s] %s (%s)", strings.ToUpper(string(sev)), title, evidence))
		list = append(list, findings.Finding{
			ID:          findings.NewID(ruleID, target.Host, 0, evidence),
			RuleID:      ruleID,
			Module:      "domain",
			Title:       title,
			Description: desc,
			Severity:    sev,
			Confidence:  conf,
			Path:        target.Raw,
			Line:        0,
			Evidence:    evidence,
			Remediation: remediation,
		})
	}

	if target.UserInfo != "" {
		addFinding(
			"DOM-LEX-USERINFO",
			"URL contains userinfo (@) credentials/authority deception",
			"Attackers place a trusted brand before '@' in URLs (e.g. https://trusted.com@evil.example) to disguise the actual destination host.",
			findings.SeverityHigh,
			findings.ConfidenceHigh,
			"userinfo="+target.UserInfo,
			"Remove embedded userinfo from the URL and verify the host portion after '@'.",
			35,
		)
	}

	if ip := net.ParseIP(target.Host); ip != nil {
		addFinding(
			"DOM-LEX-IP-LITERAL",
			"Target uses a raw IP literal instead of a domain name",
			"Legitimate public web services rarely ask users to open raw IP URLs; phishing and payload staging servers frequently use bare IP literals.",
			findings.SeverityMedium,
			findings.ConfidenceHigh,
			"ip="+ip.String(),
			"Verify ownership of this IP address via trusted infrastructure records before opening it.",
			20,
		)
	}

	if hasPunycodeLabel(target.Host) {
		addFinding(
			"DOM-LEX-PUNYCODE",
			"Domain contains IDN Punycode (xn--) label",
			"Internationalized domain labels encoded as xn-- can be abused for homograph spoofing against Latin brand names.",
			findings.SeverityMedium,
			findings.ConfidenceHigh,
			"host="+target.Host,
			"Inspect the decoded Unicode domain carefully before trusting credentials or downloads.",
			20,
		)
	}

	if hasConfusableUnicode(target.Host) {
		addFinding(
			"DOM-LEX-UNICODE-HOMOGRAPH",
			"Host mixes non-ASCII or confusable scripts (possible IDN homograph)",
			"Mixing Latin with Cyrillic, Greek, or other non-ASCII characters in a hostname is a common indicator of homograph phishing.",
			findings.SeverityHigh,
			findings.ConfidenceHigh,
			"host="+target.Host,
			"Do not trust links containing mixed Unicode scripts masquerading as ASCII brands.",
			35,
		)
	}

	if ip := net.ParseIP(target.Host); ip == nil {
		checkDomainLexicalPatterns(target, addFinding)
	}

	if target.Kind == KindURL && target.Scheme == "http" {
		addFinding(
			"DOM-LEX-CLEARTEXT-HTTP",
			"URL uses unencrypted HTTP scheme",
			"Opening or submitting data over cleartext HTTP exposes traffic to passive interception and in-transit modification.",
			findings.SeverityMedium,
			findings.ConfidenceHigh,
			"scheme=http",
			"Use HTTPS and confirm valid TLS certificate enforcement.",
			15,
		)
	}

	status := EnginePass
	summary := "No suspicious lexical, homograph, or URL deception patterns detected"
	if impact >= 30 {
		status = EngineFail
		summary = fmt.Sprintf("%d lexical risk indicator(s) triggered", len(list))
	} else if len(list) > 0 {
		status = EngineWarn
		summary = fmt.Sprintf("%d minor lexical caution indicator(s) triggered", len(list))
	}

	return EngineResult{
		Name:        EngineLexical,
		Status:      status,
		ScoreImpact: impact,
		Summary:     summary,
		Details:     details,
		DurationMs:  time.Since(start).Milliseconds(),
	}, list
}

type findingEmitter func(ruleID, title, desc string, sev findings.Severity, conf findings.Confidence, evidence, remediation string, weight int)

func checkDomainLexicalPatterns(target Target, emit findingEmitter) {
	labels := strings.Split(target.Host, ".")
	tld := labels[len(labels)-1]

	if highRiskTLDs[tld] {
		emit(
			"DOM-LEX-SUSPICIOUS-TLD",
			"Domain uses a high-abuse TLD often associated with phishing",
			fmt.Sprintf("The .%s top-level domain experiences disproportionately high disposable phishing and malware registration volume.", tld),
			findings.SeverityLow,
			findings.ConfidenceMedium,
			"tld=."+tld,
			"Corroborate domain age, TLS certificate, and brand ownership before opening.",
			10,
		)
	}

	if len(labels) >= 5 || len(target.Host) > 60 {
		emit(
			"DOM-LEX-DEEP-SUBDOMAIN",
			"Host uses excessive subdomain nesting or unusually long hostname",
			"Deep subdomain chains are commonly used to push the actual registrable domain out of mobile or browser address bars.",
			findings.SeverityLow,
			findings.ConfidenceMedium,
			fmt.Sprintf("labels=%d len=%d", len(labels), len(target.Host)),
			"Verify the rightmost registrable domain rather than relying on leading subdomain words.",
			10,
		)
	}

	// Detect lookalike typosquatting or brand impersonation.
	regDomain := registrableApprox(labels)
	regBase := strings.SplitN(regDomain, ".", 2)[0]
	for _, brand := range protectedBrandTargets {
		if target.Host == brand.domain || strings.HasSuffix(target.Host, "."+brand.domain) {
			break
		}
		if regBase != brand.name && levenshtein(regBase, brand.name) == 1 && len(brand.name) >= 5 {
			emit(
				"DOM-LEX-TYPOSQUAT",
				fmt.Sprintf("Domain closely resembles protected brand %q (1-edit typosquat)", brand.domain),
				fmt.Sprintf("Hostname %q differs from known brand %q by a single character edit.", target.Host, brand.domain),
				findings.SeverityHigh,
				findings.ConfidenceHigh,
				fmt.Sprintf("host=%s ~ brand=%s", target.Host, brand.domain),
				"Verify the official domain manually instead of following this link.",
				35,
			)
			break
		}
		if strings.Contains(target.Host, brand.name) && containsAnyKeyword(target.Host, phishingActionKeywords) {
			emit(
				"DOM-LEX-BRAND-PHISH-LURE",
				fmt.Sprintf("Domain combines brand name %q with account-action lure keywords", brand.name),
				fmt.Sprintf("Unofficial domain %q embeds brand %q alongside credential or verification lure terms.", target.Host, brand.name),
				findings.SeverityHigh,
				findings.ConfidenceMedium,
				fmt.Sprintf("host=%s brand=%s", target.Host, brand.domain),
				"Do not enter credentials; navigate directly to the official domain.",
				30,
			)
			break
		}
	}

	if target.Kind == KindURL && containsAnyKeyword(strings.ToLower(target.Path+"?"+target.Query), phishingActionKeywords) && highRiskTLDs[tld] {
		emit(
			"DOM-LEX-LURE-PATH-COMBO",
			"URL combines credential-lure path keywords with a high-risk TLD",
			"Combining sensitive auth/wallet terms in the URL path with a high-abuse TLD is a common phishing indicator.",
			findings.SeverityMedium,
			findings.ConfidenceMedium,
			"path="+target.Path,
			"Verify the domain's RDAP registration age and TLS subject before proceeding.",
			15,
		)
	}
}

func registrableApprox(labels []string) string {
	if len(labels) <= 2 {
		return strings.Join(labels, ".")
	}
	secondLast := labels[len(labels)-2]
	if len(secondLast) <= 3 && len(labels) >= 3 {
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return strings.Join(labels[len(labels)-2:], ".")
}

func hasPunycodeLabel(host string) bool {
	for _, label := range strings.Split(host, ".") {
		if strings.HasPrefix(label, "xn--") {
			return true
		}
	}
	return false
}

func hasConfusableUnicode(host string) bool {
	hasASCII := false
	hasNonASCII := false
	for _, r := range host {
		if r == '.' || r == '-' || (r >= '0' && r <= '9') {
			continue
		}
		if r <= unicode.MaxASCII {
			hasASCII = true
		} else {
			hasNonASCII = true
			if unicode.In(r, unicode.Cyrillic, unicode.Greek) {
				return true
			}
		}
	}
	return hasASCII && hasNonASCII
}

func containsAnyKeyword(s string, keywords []string) bool {
	lower := strings.ToLower(s)
	for _, kw := range keywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func levenshtein(a, b string) int {
	ra := []rune(a)
	rb := []rune(b)
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		curr[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			delCost := prev[j] + 1
			insCost := curr[j-1] + 1
			subCost := prev[j-1] + cost
			best := delCost
			if insCost < best {
				best = insCost
			}
			if subCost < best {
				best = subCost
			}
			curr[j] = best
		}
		prev, curr = curr, prev
	}
	return prev[len(rb)]
}
