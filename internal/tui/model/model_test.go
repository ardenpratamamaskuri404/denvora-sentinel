// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"context"
	"strings"
	"testing"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/app"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/tui/styles"
	tea "github.com/charmbracelet/bubbletea"
)

func newTestModel(t *testing.T, noColor bool) Model {
	t.Helper()
	svc := app.NewPreviewService(".", config.Result{Config: config.Default()})
	m := New(context.Background(), svc, "v0.1.0-test", noColor)
	snap, err := svc.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	updated, _ := m.Update(snapshotMsg{snap: snap})
	return updated.(Model)
}

func TestNavigationAcrossTabsAndHelpOverlay(t *testing.T) {
	m := newTestModel(t, true)
	if m.activeTab != TabDashboard {
		t.Fatalf("expected initial tab Dashboard, got %d", m.activeTab)
	}

	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyTab})
	m = next.(Model)
	if m.activeTab != TabFindings {
		t.Fatalf("expected TabFindings after Tab, got %d", m.activeTab)
	}

	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyShiftTab})
	m = next.(Model)
	if m.activeTab != TabDashboard {
		t.Fatalf("expected TabDashboard after Shift+Tab, got %d", m.activeTab)
	}

	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	m = next.(Model)
	if !m.showHelp || !strings.Contains(m.View(), "KEYBOARD SHORTCUTS") {
		t.Fatal("expected help modal after pressing '?'")
	}
	for _, want := range []string{"CLI COMMAND QUICK GUIDE", "SCOPE & AUTHORIZATION WARNING", "dvs update"} {
		if !strings.Contains(m.View(), want) {
			t.Fatalf("expected help modal to contain %q", want)
		}
	}

	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(Model)
	if m.showHelp {
		t.Fatal("expected Esc to close help modal")
	}

	for i, key := range []rune{'1', '2', '3', '4', '5', '6', '7'} {
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{key}})
		m = next.(Model)
		if int(m.activeTab) != i {
			t.Fatalf("key %q switched to tab %d, want %d", key, m.activeTab, i)
		}
	}
}

func TestSearchFilterAndDetailToggleInFindings(t *testing.T) {
	m := newTestModel(t, true)

	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'/'}})
	m = next.(Model)
	if m.activeTab != TabFindings || !m.searching {
		t.Fatal("expected '/' to jump to Findings search mode")
	}

	for _, r := range "AWS" {
		next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		m = next.(Model)
	}
	if got := len(m.filteredFindings()); got != 1 {
		t.Fatalf("expected 1 finding matching 'AWS', got %d", got)
	}

	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.searching {
		t.Fatal("expected Enter to exit search input mode")
	}

	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if !m.showDetail || !strings.Contains(m.View(), "FINDING DETAIL") {
		t.Fatal("expected Enter on Findings row to open FINDING DETAIL")
	}
}

func TestResponsiveTerminalSizesAndFallback(t *testing.T) {
	m := newTestModel(t, true)

	for _, sz := range []struct {
		w, h int
		want string
	}{
		{120, 36, "SCAN OVERVIEW"},
		{80, 28, "RECENT SCANS"},
		{54, 24, "MODULES"},
		{32, 10, "Terminal too small"},
	} {
		next, _ := m.Update(tea.WindowSizeMsg{Width: sz.w, Height: sz.h})
		m = next.(Model)
		view := m.View()
		if !strings.Contains(view, sz.want) {
			t.Fatalf("size %dx%d view missing %q:\n%s", sz.w, sz.h, sz.want, view)
		}
	}
}

func TestNoColorProducesZeroANSIEscapesAndQuitWorks(t *testing.T) {
	m := newTestModel(t, true)
	view := m.View()
	if strings.Contains(view, "\x1b[") {
		t.Fatalf("expected no ANSI escape sequences when noColor=true, got:\n%s", view)
	}
	if !strings.Contains(view, "SAMPLE PREVIEW") {
		t.Fatal("expected explicit SAMPLE PREVIEW label on dashboard")
	}

	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	if cmd == nil {
		t.Fatal("expected quit command on 'q'")
	}
}

func TestSanitizeTextStripsControlSequences(t *testing.T) {
	dirty := "bad\x1b[31mpath\x07/file.env"
	clean := styles.SanitizeText(dirty)
	if strings.Contains(clean, "\x1b") || strings.Contains(clean, "\x07") {
		t.Fatalf("expected control chars stripped, got %q", clean)
	}
}

func TestDomainTabInputAndAssessmentRendering(t *testing.T) {
	m := newTestModel(t, true)
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	m = next.(Model)
	if m.activeTab != TabDomain || !m.domainEditing {
		t.Fatalf("expected 'd' to open Domain tab in input mode, got tab=%d editing=%t", m.activeTab, m.domainEditing)
	}

	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(Model)
	if m.domainEditing {
		t.Fatal("expected Esc to exit domain input mode")
	}

	snap := m.snapshot
	snap.DomainAssessment = &findings.DomainAssessment{
		Target:      "example.com",
		Kind:        "domain",
		Verdict:     "SAFE",
		RiskScore:   0,
		ResolvedIPs: []string{"93.184.216.34"},
		Engines: []findings.DomainEngineSummary{
			{Name: "lexical", Status: "PASS", Summary: "Clean hostname", Details: []string{"No homograph characters"}},
		},
		TechStack: []findings.TechFingerprint{
			{Name: "Cloudflare", Category: "CDN / WAF", Evidence: "Header: CF-Ray", Confidence: "high"},
		},
	}
	snap.Findings = []findings.Finding{
		{
			RuleID:      "DOM-TEST-001",
			Module:      "domain",
			Title:       "Sample missing HSTS header",
			Severity:    findings.SeverityLow,
			Path:        "example.com",
			Evidence:    "missing=Strict-Transport-Security",
			Remediation: "Enable HSTS header on HTTPS responses.",
		},
	}
	updated, _ := m.Update(snapshotMsg{snap: snap})
	m = updated.(Model)
	view := m.View()
	for _, want := range []string{
		"DOMAIN & URL SAFETY INSPECTOR",
		"SAFE",
		"93.184.216.34",
		"No homograph characters",
		"DETECTED SECURITY FINDINGS & REMEDIATION",
		"DOM-TEST-001",
		"missing=Strict-Transport-Security",
		"Enable HSTS header on HTTPS responses.",
	} {
		if !strings.Contains(view, want) {
			t.Fatalf("expected Domain tab view to contain %q:\n%s", want, view)
		}
	}

	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyPgDown})
	m = next.(Model)
	scrolled := m.View()
	if !strings.Contains(scrolled, "Cloudflare") {
		t.Fatalf("expected scrolled Domain tab view to contain Cloudflare:\n%s", scrolled)
	}
}

func TestAllTabsRenderCleanlyAcrossTerminalSizes(t *testing.T) {
	sizes := []struct {
		w, h int
	}{
		{140, 42},
		{80, 26},
		{50, 18},
		{30, 10},
	}

	tabExpectations := []struct {
		tab  Tab
		want string
	}{
		{TabDashboard, "SCAN OVERVIEW"},
		{TabFindings, "Press / to search"},
		{TabScans, "SCAN HISTORY"},
		{TabDomain, "DOMAIN & URL SAFETY INSPECTOR"},
		{TabModules, "SECURITY MODULES"},
		{TabReports, "REPORT EXPORTS"},
		{TabSettings, "ACTIVE CONFIGURATION"},
	}

	for _, sz := range sizes {
		m := newTestModel(t, true)
		next, _ := m.Update(tea.WindowSizeMsg{Width: sz.w, Height: sz.h})
		m = next.(Model)
		for _, tc := range tabExpectations {
			m.activeTab = tc.tab
			view := m.View()
			if sz.w < minTerminalWidth || sz.h < minTerminalHeight {
				if !strings.Contains(view, "Terminal too small") {
					t.Fatalf("size %dx%d tab %d expected fallback notice, got:\n%s", sz.w, sz.h, tc.tab, view)
				}
				continue
			}
			if !strings.Contains(view, tc.want) {
				t.Fatalf("size %dx%d tab %d missing %q:\n%s", sz.w, sz.h, tc.tab, tc.want, view)
			}
			if strings.Contains(view, "\x1b[") {
				t.Fatalf("size %dx%d tab %d emitted unexpected ANSI escapes", sz.w, sz.h, tc.tab)
			}
		}
	}
}

func TestResponsiveLayoutWidthHeightAndMonochromeBrand(t *testing.T) {
	svc := app.NewPreviewService(".", config.Result{Config: config.Default()})
	m := New(context.Background(), svc, "1.5.1", false)
	snap, err := svc.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	updated, _ := m.Update(snapshotMsg{snap: snap})
	m = updated.(Model)

	for _, sz := range []struct {
		w, h       int
		wantText   string
		maxLines   int
		exactLines bool
	}{
		{140, 44, "Inspect. Understand. Secure.", 44, true},
		{120, 36, "Inspect. Understand. Secure.", 36, true},
		{84, 24, "Inspect. Understand. Secure.", 24, true},
		{56, 18, "DENVORA SENTINEL", 18, true},
	} {
		next, _ := m.Update(tea.WindowSizeMsg{Width: sz.w, Height: sz.h})
		m = next.(Model)
		view := m.View()
		if !strings.Contains(view, sz.wantText) {
			t.Fatalf("size %dx%d missing %q:\n%s", sz.w, sz.h, sz.wantText, view)
		}
		lines := strings.Split(view, "\n")
		if len(lines) > sz.maxLines || (sz.exactLines && len(lines) != sz.h) {
			t.Fatalf("size %dx%d rendered %d lines (expected %d):\n%s", sz.w, sz.h, len(lines), sz.h, view)
		}
	}
}
