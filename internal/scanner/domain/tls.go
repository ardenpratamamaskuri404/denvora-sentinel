// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
)

// TLSConfig configures optional overrides for TLS certificate inspection.
type TLSConfig struct {
	Timeout              time.Duration
	AddressOverride      string
	RootCAs              *x509.CertPool
	AllowLoopbackForTest bool
	Now                  func() time.Time
}

// AnalyzeTLS performs a passive TLS handshake and validates the leaf certificate.
func AnalyzeTLS(ctx context.Context, target Target, cfg TLSConfig) (EngineResult, []findings.Finding) {
	start := time.Now()
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	if target.Kind == KindURL && target.Scheme == "http" && cfg.AddressOverride == "" {
		return EngineResult{
			Name:        EngineTLS,
			Status:      EngineFail,
			ScoreImpact: 20,
			Summary:     "Cleartext HTTP target has no TLS encryption",
			Details:     []string{"scheme=http"},
			DurationMs:  time.Since(start).Milliseconds(),
		}, nil
	}

	port := target.Port
	if port == "" {
		port = "443"
	}
	dialAddr := cfg.AddressOverride
	if dialAddr == "" {
		dialAddr = net.JoinHostPort(target.Host, port)
	}

	dialer := NewSafeDialer(timeout, cfg.AllowLoopbackForTest)
	tlsCfg := &tls.Config{
		ServerName: target.Host,
		RootCAs:    cfg.RootCAs,
		MinVersion: tls.VersionTLS12,
	}

	rawConn, err := dialer.DialContext(ctx, "tcp", dialAddr)
	if err != nil {
		status := EngineUnavailable
		impact := 0
		var list []findings.Finding
		if errors.Is(err, ErrBlockedPrivateIP) {
			status = EngineFail
			impact = 30
			list = append(list, newDomainFinding(
				"DOM-TLS-SSRF-BLOCKED",
				target.Raw,
				"TLS probe blocked: target resolved to a non-public IP",
				"Refusing TLS dial because the target resolved to a private, loopback, or metadata IP address.",
				findings.SeverityHigh,
				findings.ConfidenceHigh,
				err.Error(),
				"Do not open links targeting private network infrastructure.",
			))
		}
		return EngineResult{
			Name:        EngineTLS,
			Status:      status,
			ScoreImpact: impact,
			Summary:     "TLS TCP connection failed",
			Details:     []string{err.Error()},
			DurationMs:  time.Since(start).Milliseconds(),
		}, list
	}

	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		unverifiedSummary := inspectUnverifiedPeer(ctx, dialAddr, target.Host, dialer)
		details := []string{"Verification error: " + err.Error()}
		if unverifiedSummary != "" {
			details = append(details, unverifiedSummary)
		}
		finding := newDomainFinding(
			"DOM-TLS-INVALID-CERT",
			target.Raw,
			"TLS certificate or handshake verification failed",
			"The remote server failed standard X.509/TLS verification (self-signed, expired, mismatched hostname, or unsupported TLS protocol).",
			findings.SeverityHigh,
			findings.ConfidenceHigh,
			strings.Join(details, "; "),
			"Do not bypass browser certificate warnings on this domain.",
		)
		return EngineResult{
			Name:        EngineTLS,
			Status:      EngineFail,
			ScoreImpact: 35,
			Summary:     "Untrusted, mismatched, or broken TLS certificate",
			Details:     details,
			DurationMs:  time.Since(start).Milliseconds(),
		}, []findings.Finding{finding}
	}

	state := tlsConn.ConnectionState()
	_ = tlsConn.Close()

	details := []string{
		fmt.Sprintf("Protocol: %s", tlsVersionName(state.Version)),
		fmt.Sprintf("Cipher: %s", tls.CipherSuiteName(state.CipherSuite)),
	}
	if len(state.PeerCertificates) == 0 {
		return EngineResult{
			Name:       EngineTLS,
			Status:     EngineWarn,
			Summary:    "TLS handshake succeeded without peer certificates",
			Details:    details,
			DurationMs: time.Since(start).Milliseconds(),
		}, nil
	}

	leaf := state.PeerCertificates[0]
	issuer := certPartyName(leaf.Issuer.CommonName, leaf.Issuer.Organization)
	subject := certPartyName(leaf.Subject.CommonName, leaf.Subject.Organization)
	details = append(details,
		fmt.Sprintf("Subject: %s", subject),
		fmt.Sprintf("Issuer: %s", issuer),
		fmt.Sprintf("Valid Until: %s", leaf.NotAfter.UTC().Format("2006-01-02")),
	)

	now := nowFn().UTC()
	daysRemaining := int(leaf.NotAfter.UTC().Sub(now).Hours() / 24)
	var list []findings.Finding
	impact := 0
	status := EnginePass
	summary := fmt.Sprintf("Valid %s cert issued by %s (%d days remaining)", tlsVersionName(state.Version), issuer, daysRemaining)

	if daysRemaining < 14 {
		status = EngineWarn
		impact = 10
		summary = fmt.Sprintf("TLS certificate expires in %d day(s)", daysRemaining)
		list = append(list, newDomainFinding(
			"DOM-TLS-EXPIRING-SOON",
			target.Raw,
			"TLS certificate is expiring within 14 days",
			"A soon-to-expire TLS certificate can cause sudden browser trust failures.",
			findings.SeverityLow,
			findings.ConfidenceHigh,
			fmt.Sprintf("not_after=%s days=%d", leaf.NotAfter.UTC().Format("2006-01-02"), daysRemaining),
			"Verify certificate renewal status before trusting ongoing operations.",
		))
	}

	return EngineResult{
		Name:        EngineTLS,
		Status:      status,
		ScoreImpact: impact,
		Summary:     summary,
		Details:     details,
		DurationMs:  time.Since(start).Milliseconds(),
	}, list
}

func inspectUnverifiedPeer(ctx context.Context, dialAddr, sni string, dialer *net.Dialer) string {
	conn, err := dialer.DialContext(ctx, "tcp", dialAddr)
	if err != nil {
		return ""
	}
	// #nosec G402 -- read-only diagnostic fallback after verified TLS handshake failure; no HTTP payload or credentials transmitted.
	cfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = tc.Close()
		return ""
	}
	state := tc.ConnectionState()
	_ = tc.Close()
	if len(state.PeerCertificates) == 0 {
		return ""
	}
	leaf := state.PeerCertificates[0]
	return fmt.Sprintf("Peer Subject=%s Issuer=%s NotAfter=%s",
		certPartyName(leaf.Subject.CommonName, leaf.Subject.Organization),
		certPartyName(leaf.Issuer.CommonName, leaf.Issuer.Organization),
		leaf.NotAfter.UTC().Format("2006-01-02"),
	)
}

func certPartyName(cn string, org []string) string {
	if strings.TrimSpace(cn) != "" {
		return cn
	}
	if len(org) > 0 {
		return strings.Join(org, ", ")
	}
	return "unknown"
}

func tlsVersionName(ver uint16) string {
	switch ver {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	default:
		return fmt.Sprintf("TLS 0x%04x", ver)
	}
}
