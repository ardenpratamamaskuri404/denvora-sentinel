// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"fmt"
	"strings"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/tui/styles"
	"github.com/charmbracelet/lipgloss"
)

// View renders the complete terminal UI layout, adapting to terminal size.
func (m Model) View() string {
	if m.width > 0 && m.height > 0 && (m.width < minTerminalWidth || m.height < minTerminalHeight) {
		return m.renderTooSmall()
	}

	contentWidth := m.width
	if contentWidth <= 0 {
		contentWidth = 100
	}

	var sections []string
	sections = append(sections, m.renderHeader(contentWidth))
	sections = append(sections, m.renderNav(contentWidth))

	if m.snapshot.Notice != "" {
		sections = append(sections, m.theme.Banner.Width(contentWidth).Render(m.snapshot.Notice))
	}
	if m.errMsg != "" {
		sections = append(sections, m.theme.SevCritical.Render("Error: "+styles.SanitizeText(m.errMsg)))
	} else if m.statusMsg != "" {
		sections = append(sections, m.theme.Muted.Render("Status: "+m.statusMsg))
	}

	if m.showHelp {
		sections = append(sections, m.renderHelpModal(contentWidth))
	} else {
		sections = append(sections, m.renderBody(contentWidth))
	}

	sections = append(sections, m.renderFooter(contentWidth))
	return strings.Join(sections, "\n")
}

func (m Model) renderTooSmall() string {
	msg := fmt.Sprintf(
		"DENVORA SENTINEL\nTerminal too small (%dx%d).\nResize to at least %dx%d or run:\n  dvs --help | dvs version | dvs settings",
		m.width, m.height, minTerminalWidth, minTerminalHeight,
	)
	return m.theme.Text.Render(msg)
}

func (m Model) renderHeader(width int) string {
	ver := m.version
	if ver == "" {
		ver = "v0.1"
	}
	left := m.theme.Brand.Render("DENVORA SENTINEL") + m.theme.Muted.Render("  "+ver)
	right := m.theme.Ready.Render("[READY]")
	if !m.theme.NoColor {
		right = m.theme.Ready.Render("● READY")
	}
	gap := max(width-lipgloss.Width(left)-lipgloss.Width(right)-2, 1)
	line := left + strings.Repeat(" ", gap) + right
	return m.theme.Header.Width(width).Render(line)
}

func (m Model) renderNav(width int) string {
	var tabs []string
	for i, title := range tabTitles {
		if Tab(i) == m.activeTab {
			tabs = append(tabs, m.theme.NavActive.Render(title))
		} else {
			tabs = append(tabs, m.theme.NavInactive.Render(title))
		}
	}
	row := strings.Join(tabs, " ")
	if lipgloss.Width(row) > width {
		row = fmt.Sprintf("[%d/%d] %s", int(m.activeTab)+1, len(tabTitles), tabTitles[m.activeTab])
	}
	return row
}

func (m Model) renderBody(width int) string {
	switch m.activeTab {
	case TabDashboard:
		return m.renderDashboard(width)
	case TabFindings:
		return m.renderFindings(width)
	case TabScans:
		return m.renderScans(width)
	case TabDomain:
		return m.renderDomain(width)
	case TabModules:
		return m.renderModules(width)
	case TabReports:
		return m.renderReports(width)
	case TabSettings:
		return m.renderSettings(width)
	default:
		return m.renderDashboard(width)
	}
}

func (m Model) renderDashboard(width int) string {
	target := styles.TruncatePath(m.snapshot.Target, max(width-24, 20))
	if target == "" {
		target = "."
	}
	modeLabel := "Live Local Scanner (v0.2)"
	sevTitle := "SEVERITY"
	recentTitle := "RECENT SCANS"
	if m.snapshot.UsingSampleData {
		modeLabel = "v0.1 Sample Preview"
		sevTitle = "SEVERITY (SAMPLE)"
		recentTitle = "RECENT SCANS (SAMPLE PREVIEW)"
	}
	meta := fmt.Sprintf("PROJECT: %s   |   MODE: %s", target, modeLabel)

	overview := strings.Join([]string{
		m.theme.PanelTitle.Render("SCAN OVERVIEW"),
		fmt.Sprintf("Scans:    %d", len(m.snapshot.RecentScans)),
		fmt.Sprintf("Findings: %d", m.snapshot.Summary.TotalFindings),
		fmt.Sprintf("Files:    %d scanned", m.snapshot.Summary.FilesScanned),
	}, "\n")

	sev := strings.Join([]string{
		m.theme.PanelTitle.Render(sevTitle),
		fmt.Sprintf("%s %d", m.theme.SeverityLabel("critical"), m.snapshot.Summary.BySeverity.Critical),
		fmt.Sprintf("%s %d", m.theme.SeverityLabel("high"), m.snapshot.Summary.BySeverity.High),
		fmt.Sprintf("%s  %d", m.theme.SeverityLabel("medium"), m.snapshot.Summary.BySeverity.Medium),
		fmt.Sprintf("%s  %d", m.theme.SeverityLabel("low"), m.snapshot.Summary.BySeverity.Low),
	}, "\n")

	var modLines []string
	modLines = append(modLines, m.theme.PanelTitle.Render("MODULES"))
	for _, mod := range m.snapshot.Modules {
		modLines = append(modLines, fmt.Sprintf("%-13s %s", mod.ID, strings.ToUpper(string(mod.Status))))
	}
	mods := strings.Join(modLines, "\n")

	var grid string
	switch {
	case width >= wideBreakpoint:
		colW := max((width-6)/3, 22)
		grid = lipgloss.JoinHorizontal(
			lipgloss.Top,
			m.theme.Panel.Width(colW).Render(overview),
			m.theme.Panel.Width(colW).Render(sev),
			m.theme.Panel.Width(colW).Render(mods),
		)
	case width >= mediumBreakpoint:
		colW := max((width-4)/2, 24)
		top := lipgloss.JoinHorizontal(
			lipgloss.Top,
			m.theme.Panel.Width(colW).Render(overview),
			m.theme.Panel.Width(colW).Render(sev),
		)
		grid = top + "\n" + m.theme.Panel.Width(width-2).Render(mods)
	default:
		panelW := max(width-2, 24)
		grid = strings.Join([]string{
			m.theme.Panel.Width(panelW).Render(overview),
			m.theme.Panel.Width(panelW).Render(sev),
			m.theme.Panel.Width(panelW).Render(mods),
		}, "\n")
	}

	var recent []string
	recent = append(recent, m.theme.PanelTitle.Render(recentTitle))
	for _, sc := range m.snapshot.RecentScans {
		recent = append(recent, fmt.Sprintf("%-10s %-28s findings=%d", strings.ToUpper(string(sc.Status)), styles.TruncatePath(sc.Target, 28), sc.FindingCount))
	}
	recentBox := m.theme.Panel.Width(max(width-2, 24)).Render(strings.Join(recent, "\n"))

	return meta + "\n" + grid + "\n" + recentBox
}

func (m Model) renderFindings(width int) string {
	var lines []string
	searchLabel := "Filter (/): " + m.search.View()
	if !m.searching && m.search.Value() == "" {
		searchLabel = m.theme.Muted.Render("Press / to search by title, rule ID, or path")
	}
	lines = append(lines, searchLabel)

	list := m.filteredFindings()
	if len(list) == 0 {
		lines = append(lines, m.theme.Muted.Render("No findings match the current filter. Press Esc to clear."))
		return m.theme.Panel.Width(max(width-2, 24)).Render(strings.Join(lines, "\n"))
	}

	for i, f := range list {
		prefix := "  "
		if i == m.cursor {
			prefix = "> "
		}
		row := fmt.Sprintf("%s%s %-12s %s (%s:%d)",
			prefix,
			m.theme.SeverityLabel(f.Severity),
			f.RuleID,
			styles.SanitizeText(f.Title),
			styles.TruncatePath(f.Path, 26),
			f.Line,
		)
		if i == m.cursor {
			row = m.theme.SelectedRow.Render(row)
		}
		lines = append(lines, row)
	}

	out := m.theme.Panel.Width(max(width-2, 24)).Render(strings.Join(lines, "\n"))
	if m.showDetail && m.cursor >= 0 && m.cursor < len(list) {
		f := list[m.cursor]
		detail := strings.Join([]string{
			m.theme.PanelTitle.Render("FINDING DETAIL"),
			fmt.Sprintf("ID:          %s", f.ID),
			fmt.Sprintf("Rule/Module: %s (%s)", f.RuleID, f.Module),
			fmt.Sprintf("Severity:    %s   Confidence: %s", f.Severity, f.Confidence),
			fmt.Sprintf("Location:    %s:%d", styles.SanitizeText(f.Path), f.Line),
			fmt.Sprintf("Evidence:    %s", styles.SanitizeText(f.Evidence)),
			fmt.Sprintf("Remediation: %s", styles.SanitizeText(f.Remediation)),
		}, "\n")
		out += "\n" + m.theme.Panel.Width(max(width-2, 24)).Render(detail)
	}
	return out
}

func (m Model) renderScans(width int) string {
	var lines []string
	scansTitle := "SCAN HISTORY"
	if m.snapshot.UsingSampleData {
		scansTitle = "SCAN HISTORY (SAMPLE PREVIEW)"
	}
	lines = append(lines, m.theme.PanelTitle.Render(scansTitle))
	if len(m.snapshot.RecentScans) == 0 {
		lines = append(lines, m.theme.Muted.Render("No scans recorded yet. Press r to start a scan."))
	}
	for i, sc := range m.snapshot.RecentScans {
		prefix := "  "
		if i == m.cursor {
			prefix = "> "
		}
		row := fmt.Sprintf("%s%-14s %-10s target=%s findings=%d (%dms)",
			prefix, sc.ID, strings.ToUpper(string(sc.Status)),
			styles.TruncatePath(sc.Target, 24), sc.FindingCount, sc.DurationMs)
		if i == m.cursor {
			row = m.theme.SelectedRow.Render(row)
		}
		lines = append(lines, row)
	}
	return m.theme.Panel.Width(max(width-2, 24)).Render(strings.Join(lines, "\n"))
}

func (m Model) renderDomain(width int) string {
	var lines []string
	lines = append(lines, m.theme.PanelTitle.Render("DOMAIN & URL SAFETY INSPECTOR"))

	if m.domainEditing {
		lines = append(lines, "Target (d): "+m.domainInput.View())
	} else {
		lines = append(lines, m.theme.Muted.Render("Press d to inspect a domain or URL interactively (or use CLI: dvs domain <host> / dvs url <url>)"))
	}

	da := m.snapshot.DomainAssessment
	if da == nil {
		lines = append(lines, "", m.theme.Muted.Render("No domain or URL has been inspected in this session yet."))
		return m.theme.Panel.Width(max(width-2, 24)).Render(strings.Join(lines, "\n"))
	}

	lines = append(lines,
		"",
		fmt.Sprintf("Target:  %s (%s)", styles.SanitizeText(da.Target), styles.SanitizeText(da.Kind)),
		fmt.Sprintf("Verdict: %s   Risk Score: %d/100", m.domainVerdictLabel(da.Verdict), da.RiskScore),
	)
	if len(da.ResolvedIPs) > 0 {
		lines = append(lines, fmt.Sprintf("IPs:     %s", styles.SanitizeText(strings.Join(da.ResolvedIPs, ", "))))
	}
	if da.FinalURL != "" && da.FinalURL != da.Target {
		lines = append(lines, fmt.Sprintf("Final:   %s", styles.SanitizeText(da.FinalURL)))
	}

	if len(da.Engines) > 0 {
		lines = append(lines, "", m.theme.PanelTitle.Render("ENGINE BREAKDOWN"))
		for _, eng := range da.Engines {
			lines = append(lines, fmt.Sprintf("  %-8s [%-11s] %s", eng.Name, eng.Status, styles.SanitizeText(eng.Summary)))
		}
	}

	if len(da.TechStack) > 0 {
		lines = append(lines, "", m.theme.PanelTitle.Render("DETECTED INFRASTRUCTURE & TECH CLUES"))
		for _, t := range da.TechStack {
			lines = append(lines, fmt.Sprintf("  %-18s %-24s %s", styles.SanitizeText(t.Name), "["+styles.SanitizeText(t.Category)+"]", styles.SanitizeText(t.Evidence)))
		}
	}

	return m.theme.Panel.Width(max(width-2, 24)).Render(strings.Join(lines, "\n"))
}

func (m Model) domainVerdictLabel(verdict string) string {
	switch strings.ToUpper(verdict) {
	case "RISKY":
		return m.theme.SeverityLabel("critical") + " RISKY"
	case "CAUTION":
		return m.theme.SeverityLabel("medium") + " CAUTION"
	default:
		return m.theme.Ready.Render("SAFE")
	}
}

func (m Model) renderModules(width int) string {
	var lines []string
	lines = append(lines, m.theme.PanelTitle.Render("SECURITY MODULES"))
	for i, mod := range m.snapshot.Modules {
		prefix := "  "
		if i == m.cursor {
			prefix = "> "
		}
		row := fmt.Sprintf("%s%-14s [%-7s] %-10s %s",
			prefix, mod.Name, mod.TargetVersion, strings.ToUpper(string(mod.Status)), mod.Description)
		if i == m.cursor {
			row = m.theme.SelectedRow.Render(row)
		}
		lines = append(lines, row)
	}
	return m.theme.Panel.Width(max(width-2, 24)).Render(strings.Join(lines, "\n"))
}

func (m Model) renderReports(width int) string {
	lines := []string{
		m.theme.PanelTitle.Render("REPORT EXPORTS"),
		"Supported export formats (active in v0.7):",
		"  - JSON (schema v1.0.0)   [dvs report --format json]",
		"  - HTML (self-contained)  [dvs report --format html]",
		"  - SARIF 2.1.0 (CI/CD)    [dvs report --format sarif]",
		"",
		m.theme.Muted.Render("All exports enforce secret redaction prior to serialization and persistence."),
	}
	return m.theme.Panel.Width(max(width-2, 24)).Render(strings.Join(lines, "\n"))
}

func (m Model) renderSettings(width int) string {
	cfg := m.snapshot.Config.Config
	src := m.snapshot.Config.ConfigPath
	if src == "" {
		src = "(built-in defaults)"
	}
	failOn := cfg.Output.FailOn
	if failOn == "" {
		failOn = "(disabled)"
	}
	lines := []string{
		m.theme.PanelTitle.Render("ACTIVE CONFIGURATION (NON-SECRET)"),
		fmt.Sprintf("Source:          %s", styles.SanitizeText(src)),
		fmt.Sprintf("Max File Size:   %d bytes", cfg.Scan.MaxFileSizeBytes),
		fmt.Sprintf("Follow Symlinks: %t", cfg.Scan.FollowSymlinks),
		fmt.Sprintf("Offline Mode:    %t", cfg.Scan.Offline),
		fmt.Sprintf("History Enabled: %t (retention %dd)", cfg.History.Enabled, cfg.History.RetentionDays),
		fmt.Sprintf("Output Format:   %s (fail_on=%s, no_color=%t)", cfg.Output.Format, failOn, cfg.Output.NoColor),
	}
	return m.theme.Panel.Width(max(width-2, 24)).Render(strings.Join(lines, "\n"))
}

func (m Model) renderHelpModal(width int) string {
	lines := []string{
		m.theme.PanelTitle.Render("KEYBOARD SHORTCUTS"),
		"  Tab / Shift+Tab   Switch views (Dashboard..Settings)",
		"  Left / Right      Switch views",
		"  Up / Down / j / k Move selection in lists",
		"  Enter             Open / toggle item details",
		"  /                 Search findings",
		"  d                 Inspect domain or URL safety",
		"  r                 Trigger scan (v0.2+ scanner hook)",
		"  ?                 Toggle this help overlay",
		"  Esc               Close overlay / clear filter",
		"  q / Ctrl+C        Quit Denvora Sentinel",
	}
	return m.theme.Modal.Width(max(min(width-4, 68), 36)).Render(strings.Join(lines, "\n"))
}

func (m Model) renderFooter(width int) string {
	hints := "? Help  Tab/<- -> Views  Up/Down Move  Enter Open  / Search  r Scan  q Quit"
	if len(hints) > width {
		hints = "? Help  Tab Views  Enter Open  q Quit"
	}
	return m.theme.Footer.Width(width).Render(hints)
}
