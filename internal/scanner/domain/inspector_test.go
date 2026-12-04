// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestInspectOrchestrator(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

	t.Run("offline phishing URL returns RISKY and skips network engines", func(t *testing.T) {
		res, err := Inspect(context.Background(), "http://paypal.com@evil-login.xyz/signin", InspectorConfig{
			Kind:    KindURL,
			Offline: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Assessment.Verdict != string(VerdictRisky) {
			t.Fatalf("expected RISKY verdict, got %s (score=%d)", res.Assessment.Verdict, res.Assessment.RiskScore)
		}
		skippedCount := 0
		for _, e := range res.Assessment.Engines {
			if e.Status == string(EngineSkipped) {
				skippedCount++
			}
		}
		if skippedCount != 6 {
			t.Fatalf("expected 6 network engines skipped in offline mode, got %d", skippedCount)
		}
	})

	t.Run("mocked online healthy URL returns SAFE with tech stack", func(t *testing.T) {
		webSrv, pool := newNamedTLSServer(t, "app.example.com", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "nginx/1.26")
			w.Header().Set("X-Vercel-Id", "sin1::abc")
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
			w.Header().Set("Content-Security-Policy", "default-src 'self'")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = w.Write([]byte(`<html><script src="/_next/static/chunk.js"></script></html>`))
		}))
		defer webSrv.Close()

		rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{
				"ldhName":"example.com",
				"events":[{"eventAction":"registration","eventDate":"2018-05-01T00:00:00Z"}]
			}`))
		}))
		defer rdapSrv.Close()

		intelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"query_status":"no_results"}`))
		}))
		defer intelSrv.Close()

		addr := strings.TrimPrefix(webSrv.URL, "https://")
		httpClient := &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
				DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				},
			},
		}

		res, err := Inspect(context.Background(), "https://app.example.com/dashboard", InspectorConfig{
			Kind: KindURL,
			Resolver: mockDNSResolver{
				hosts: map[string][]string{"app.example.com": {"93.184.216.34"}},
				ns:    map[string][]*net.NS{"app.example.com": {{Host: "ns1.cloudflare.com."}}},
				mx:    map[string][]*net.MX{"app.example.com": {{Host: "aspmx.l.google.com."}}},
				txt: map[string][]string{
					"app.example.com":        {"v=spf1 -all"},
					"_dmarc.app.example.com": {"v=DMARC1; p=reject;"},
				},
			},
			RDAP: RDAPConfig{
				BaseURL:    rdapSrv.URL,
				HTTPClient: rdapSrv.Client(),
				Now:        func() time.Time { return now },
			},
			TLS: TLSConfig{
				AddressOverride:      addr,
				RootCAs:              pool,
				AllowLoopbackForTest: true,
				Now:                  func() time.Time { return now },
			},
			HTTP: HTTPConfig{
				HTTPClient: httpClient,
			},
			ThreatIntel: ThreatIntelConfig{
				Endpoint:   intelSrv.URL,
				HTTPClient: intelSrv.Client(),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Assessment.Verdict != string(VerdictSafe) {
			t.Fatalf("expected SAFE verdict on clean mocked site, got %+v", res.Assessment)
		}
		if len(res.Assessment.TechStack) < 4 {
			t.Fatalf("expected detected tech clues (Cloudflare, Google, Nginx, Vercel, Next.js), got %+v", res.Assessment.TechStack)
		}
	})
}

func newNamedTLSServer(t *testing.T, dnsName string, handler http.Handler) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2027, 12, 31, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{dnsName},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  key,
		}},
		MinVersion: tls.VersionTLS12,
	}
	srv.StartTLS()
	return srv, pool
}
