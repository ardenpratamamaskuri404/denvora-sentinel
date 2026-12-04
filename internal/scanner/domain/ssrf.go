// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package domain

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

const defaultMaxRedirects = 5

var (
	// ErrBlockedPrivateIP indicates an address resolved to a restricted or private IP range.
	ErrBlockedPrivateIP = errors.New("outbound probe blocked: target resolves to a private, loopback, or link-local IP")
	cgnatPrefix         = netip.MustParsePrefix("100.64.0.0/10")
)

// ValidatePublicIP rejects loopback, RFC1918 private, CGNAT, link-local
// (cloud metadata 169.254.0.0/16), multicast, and unspecified addresses.
func ValidatePublicIP(ip net.IP) error {
	if ip == nil {
		return errors.New("empty IP address")
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return fmt.Errorf("%w (%s)", ErrBlockedPrivateIP, ip.String())
	}
	if addr, ok := netip.AddrFromSlice(ip); ok {
		addr = addr.Unmap()
		if cgnatPrefix.Contains(addr) {
			return fmt.Errorf("%w (%s)", ErrBlockedPrivateIP, ip.String())
		}
	}
	return nil
}

// NewSafeDialer builds a net.Dialer whose Control hook validates every dialed IP
// immediately prior to socket connect, mitigating SSRF and DNS rebinding (TM-09).
func NewSafeDialer(timeout time.Duration, allowLoopbackForTest bool) *net.Dialer {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	return &net.Dialer{
		Timeout: timeout,
		Control: func(_ string, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				host = address
			}
			ip := net.ParseIP(host)
			if ip == nil {
				return fmt.Errorf("invalid dialed IP %q", host)
			}
			if allowLoopbackForTest && ip.IsLoopback() {
				return nil
			}
			return ValidatePublicIP(ip)
		},
	}
}

// NewSafeHTTPClient builds a passive HTTP client protected by NewSafeDialer and
// strict redirect limits (HTTP/HTTPS only, bounded hops, no userinfo tricks).
func NewSafeHTTPClient(timeout time.Duration, allowLoopbackForTest bool, maxRedirects int) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if maxRedirects <= 0 {
		maxRedirects = defaultMaxRedirects
	}
	dialer := NewSafeDialer(timeout, allowLoopbackForTest)
	transport := &http.Transport{
		Proxy:               nil, // Ignore proxy environment overrides to avoid SSRF bypasses.
		DialContext:         dialer.DialContext,
		TLSHandshakeTimeout: timeout,
		MaxIdleConns:        4,
		IdleConnTimeout:     15 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("redirect limit exceeded (%d hops)", maxRedirects)
			}
			scheme := strings.ToLower(req.URL.Scheme)
			if scheme != "http" && scheme != "https" {
				return fmt.Errorf("redirect to disallowed scheme %q blocked", scheme)
			}
			if req.URL.User != nil {
				return errors.New("redirect containing userinfo blocked")
			}
			return nil
		},
	}
}
