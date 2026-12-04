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

	sections = append(sections, m.renderQuickBar(contentWidth))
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
		ver = "1.5.0"
	}
	readyDot := "[READY]"
	if !m.theme.NoColor {
		readyDot = "● READY"
	}

	implemented := 0
	for _, mod := range m.snapshot.Modules {
		if mod.Status == "implemented" {
			implemented++
		}
	}
	totalMods := max(len(m.snapshot.Modules), 1)
	pct := (implemented * 100) / totalMods
	barFill := max((implemented*10)/totalMods, 0)
	bar := strings.Repeat("█", barFill) + strings.Repeat("░", 10-barFill)
	if m.theme.NoColor {
		bar = strings.Repeat("#", barFill) + strings.Repeat("-", 10-barFill)
	}

	if width < 86 {
		left := m.theme.Brand.Render("DENVORA SENTINEL") + m.theme.Muted.Render("  v"+strings.TrimPrefix(ver, "v"))
		right := m.theme.Ready.Render(readyDot)
		gap := max(width-lipgloss.Width(left)-lipgloss.Width(right)-2, 1)
		return m.theme.Header.Width(width).Render(left + strings.Repeat(" ", gap) + right)
	}

	logoRows := []string{
		m.theme.Muted.Render("Welcome to"),
		m.theme.LogoTop.Render("██████╗ ███████╗███╗   ██╗██╗   ██╗ ██████╗ ██████╗  █████╗ "),
		m.theme.LogoMid.Render("██╔══██╗██╔════╝████╗  ██║██║   ██║██╔═══██╗██╔══██╗██╔══██╗"),
		m.theme.LogoBot.Render("██████╔╝███████╗██║ ╚████║ ╚████╔╝ ╚██████╔╝██║  ██║██║  ██║"),
		m.theme.Muted.Render("╚═════╝ ╚══════╝╚═╝  ╚═══╝  ╚═══╝   ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝  SENTINEL"),
	}
	if m.theme.NoColor {
		logoRows = []string{
			"Welcome to",
			" ____  _____ _   ___     _____  ____    _    ",
			"|  _ \\| ____| \\ | \\ \\   / / _ \\|  _ \\  / \\   ",
			"| | | |  _| |  \\| |\\ \\ / / | | | |_) |/ _ \\  ",
			"|____/|_____|_|\\__| \\_/  \\___/|_| \\_/_/ \\_\\ SENTINEL",
		}
	}

	target := styles.TruncatePath(m.snapshot.Target, 26)
	if target == "" {
		target = "."
	}
	metaRows := []string{
		m.theme.Brand.Render("CLI v"+strings.TrimPrefix(ver, "v")) + "  " + m.theme.Ready.Render(readyDot),
		m.theme.Muted.Render("Target:  ") + m.theme.Text.Render(target),
		m.theme.Muted.Render("Scans:   ") + m.theme.Text.Render(fmt.Sprintf("%d recorded  |  Findings: %d", len(m.snapshot.RecentScans), m.snapshot.Summary.TotalFindings)),
		m.theme.Muted.Render("Modules: ") + fmt.Sprintf("[%s] %d%% (%d/%d)", bar, pct, implemented, len(m.snapshot.Modules)),
		m.theme.Muted.Render("Docs:    https://github.com/ardenpratamamaskuri404/denvora-sentinel"),
	}

	leftBlock := strings.Join(logoRows, "\n")
	rightBlock := strings.Join(metaRows, "\n")
	gap := max(width-lipgloss.Width(leftBlock)-lipgloss.Width(rightBlock)-3, 2)
	joined := lipgloss.JoinHorizontal(lipgloss.Top, leftBlock, strings.Repeat(" ", gap), rightBlock)
	return m.theme.Header.Width(width).Render(joined)
}

func (m Model) renderNav(width int) string {
	var tabs []string
	for i, title := range tabTitles {
		num := i + 1
		marker := "○"
		if m.theme.NoColor {
			marker = " "
		}
		if Tab(i) == m.activeTab {
			marker = "●"
			if m.theme.NoColor {
				marker = "*"
			}
			tabs = append(tabs, m.theme.NavActive.Render(fmt.Sprintf("%s %d %s", marker, num, title)))
		} else {
			tabs = append(tabs, m.theme.NavInactive.Render(fmt.Sprintf("%s %d %s", marker, num, title)))
		}
	}
	row := lipgloss.JoinHorizontal(lipgloss.Top, tabs...)
	if lipgloss.Width(row) > width {
		row = fmt.Sprintf("[%d/%d] %s  (1-7 to switch)", int(m.activeTab)+1, len(tabTitles), tabTitles[m.activeTab])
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
	modeLabel := "Live Local Core"
	sevTitle := "SEVERITY"
	recentTitle := "RECENT SCANS"
	if m.snapshot.UsingSampleData {
		modeLabel = "Sample Preview"
		sevTitle = "SEVERITY (SAMPLE)"
		recentTitle = "RECENT SCANS (SAMPLE PREVIEW)"
	}
	meta := m.theme.Muted.Render(fmt.Sprintf("WORKSPACE: %s   |   ENGINE: %s", target, modeLabel))

	overview := strings.Join([]string{
		m.theme.PanelTitle.Render("SCAN OVERVIEW"),
		fmt.Sprintf("Scans:    %d", len(m.snapshot.RecentScans)),
		fmt.Sprintf("Findings: %d", m.snapshot.Summary.TotalFindings),
		fmt.Sprintf("Files:    %d scanned", m.snapshot.Summary.FilesScanned),
		fmt.Sprintf("Skipped:  %d", m.snapshot.Summary.FilesSkipped),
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
		if len(modLines) >= 9 {
			break
		}
		modLines = append(modLines, fmt.Sprintf("%-13s %s", mod.ID, strings.ToUpper(string(mod.Status))))
	}
	mods := strings.Join(modLines, "\n")

	cardHeight := max(len(modLines), 6)
	var grid string
	switch {
	case width >= wideBreakpoint:
		colW := max((width-6)/3, 22)
		grid = lipgloss.JoinHorizontal(
			lipgloss.Top,
			m.theme.Panel.Width(colW).Height(cardHeight).Render(overview),
			m.theme.Panel.Width(colW).Height(cardHeight).Render(sev),
			m.theme.Panel.Width(colW).Height(cardHeight).Render(mods),
		)
	case width >= mediumBreakpoint:
		colW := max((width-4)/2, 24)
		top := lipgloss.JoinHorizontal(
			lipgloss.Top,
			m.theme.Panel.Width(colW).Height(6).Render(overview),
			m.theme.Panel.Width(colW).Height(6).Render(sev),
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
	if len(m.snapshot.RecentScans) == 0 {
		recent = append(recent, m.theme.Muted.Render("No scan history recorded yet. Press s to scan or d to check a domain/URL."))
	}
	for i, sc := range m.snapshot.RecentScans {
		if i >= 6 {
			break
		}
		recent = append(recent, fmt.Sprintf("%-10s %-30s findings=%d", strings.ToUpper(string(sc.Status)), styles.TruncatePath(sc.Target, 30), sc.FindingCount))
	}
	recentBox := m.theme.Panel.Width(max(width-2, 24)).Render(strings.Join(recent, "\n"))

	scopeNote := m.theme.Panel.Width(max(width-2, 24)).Render(strings.Join([]string{
		m.theme.PanelTitle.Render("COMMAND GUIDE & SCOPE WARNING"),
		"CLI Quick Start:  dvs check <path|domain|url>  |  dvs scan <path>  |  dvs sbom <path>  |  dvs update",
		m.theme.SevMedium.Render("WARNING:") + " Only scan repositories, systems, and domains you own or are authorized to inspect.",
		m.theme.Muted.Render("Adjust scope anytime via .dvsignore, --offline (no DNS/TLS/OSV/ThreatIntel probes), or dvs init."),
	}, "\n"))

	return meta + "\n" + grid + "\n" + recentBox + "\n" + scopeNote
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
		lines = append(lines, m.theme.Muted.Render("No scans recorded yet. Press s or r to start a scan."))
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
		"Supported export formats:",
		"  - JSON (schema v1.0.0)   [dvs report --format json]",
		"  - HTML (self-contained)  [dvs report --format html]",
		"  - SARIF 2.1.0 (CI/CD)    [dvs report --format sarif]",
		"  - SBOM CycloneDX / SPDX  [dvs sbom <path> --format cyclonedx|spdx]",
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
		"",
		m.theme.PanelTitle.Render("SCOPE & SAFETY CONTROLS"),
		"  - Create/edit .dvsignore (or run `dvs init`) to exclude paths from local scans.",
		"  - Pass --offline to disable live DNS, RDAP, TLS, HTTP, OSV, and Threat-Intel lookups.",
		"  - Pass --max-file-size or --fail-on to tune scan boundaries and CI exit gates.",
	}
	return m.theme.Panel.Width(max(width-2, 24)).Render(strings.Join(lines, "\n"))
}

func (m Model) renderHelpModal(width int) string {
	lines := []string{
		m.theme.PanelTitle.Render("KEYBOARD SHORTCUTS"),
		"  1 - 7             Jump directly to Dashboard..Settings",
		"  Tab / Shift+Tab   Switch views (Dashboard..Settings)",
		"  Left / Right      Switch views",
		"  Up / Down / j / k Move selection in lists",
		"  Enter             Open / toggle item details",
		"  /                 Search findings",
		"  d                 Inspect domain or URL safety",
		"  s / r             Trigger local workspace scan",
		"  ?                 Toggle this help overlay",
		"  Esc               Close overlay / clear filter",
		"  q / Ctrl+C        Quit Denvora Sentinel",
		"",
		m.theme.PanelTitle.Render("CLI COMMAND QUICK GUIDE"),
		"  dvs check <target>        Auto-detect path, domain, or URL",
		"  dvs scan <dir>            Full local security scan",
		"  dvs domain <host>         Domain/URL phishing & TLS check",
		"  dvs sbom <dir>            Export CycloneDX / SPDX SBOM",
		"  dvs update [--check]      Self-update to latest GitHub release",
		"",
		m.theme.PanelTitle.Render("SCOPE & AUTHORIZATION WARNING"),
		"  Only scan repositories, apps, and domains you own or have",
		"  explicit authorization to assess. Adjust scope via .dvsignore,",
		"  --offline (no live network probes), or --max-file-size.",
	}
	return m.theme.Modal.Width(max(min(width-4, 74), 40)).Render(strings.Join(lines, "\n"))
}

func (m Model) renderQuickBar(width int) string {
	var body string
	switch {
	case m.domainEditing:
		body = m.theme.Brand.Render("CHECK TARGET (Domain / URL): ") + m.domainInput.View() + "   " + m.theme.Muted.Render("[Enter run | Esc cancel]")
	case m.searching:
		body = m.theme.Brand.Render("FILTER FINDINGS (/): ") + m.search.View() + "   " + m.theme.Muted.Render("[Enter apply | Esc clear]")
	default:
		body = m.theme.Muted.Render("Quick Input > Press ") +
			m.theme.Text.Render("d") + m.theme.Muted.Render(" to check domain/URL, ") +
			m.theme.Text.Render("s") + m.theme.Muted.Render(" to scan workspace, or ") +
			m.theme.Text.Render("/") + m.theme.Muted.Render(" to search findings.")
	}
	return m.theme.PromptBox.Width(max(width-2, 24)).Render(body)
}

func (m Model) renderFooter(width int) string {
	hints := "1-7 Tabs  |  s Scan  |  d Check Domain/URL  |  / Search  |  Enter Details  |  ? Help  |  q Quit"
	if len(hints) > width {
		hints = "1-7 Tabs | s Scan | d Domain | ? Help | q Quit"
	}
	return m.theme.Footer.Width(width).Render(hints)
}
