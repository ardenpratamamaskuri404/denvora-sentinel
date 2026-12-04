// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"fmt"
	"strings"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/tui/styles"
	"github.com/charmbracelet/lipgloss"
)

const brandSlogan = "Inspect. Understand. Secure."

// View renders the complete terminal UI layout, filling available terminal height
// cleanly while docking the Quick Input bar and footer to the bottom edge.
func (m Model) View() string {
	if m.width > 0 && m.height > 0 && (m.width < minTerminalWidth || m.height < minTerminalHeight) {
		return m.renderTooSmall()
	}

	contentWidth := m.width
	if contentWidth <= 0 {
		contentWidth = 104
	}
	contentHeight := m.height
	if contentHeight <= 0 {
		contentHeight = 36
	}

	var topSections []string
	topSections = append(topSections, m.renderHeader(contentWidth, contentHeight))
	topSections = append(topSections, m.renderNav(contentWidth, contentHeight))
	if m.height == 0 || m.height >= 21 || m.errMsg != "" {
		if statusBar := m.renderStatusLine(contentWidth); statusBar != "" {
			topSections = append(topSections, statusBar)
		}
	}
	topBlock := strings.Join(topSections, "\n")

	bottomBlock := strings.Join([]string{
		m.renderQuickBar(contentWidth),
		m.renderFooter(contentWidth),
	}, "\n")

	topH := lipgloss.Height(topBlock)
	botH := lipgloss.Height(bottomBlock)
	bodyAvailH := max(contentHeight-topH-botH, 6)

	var body string
	if m.showHelp {
		modal := m.renderHelpModal(contentWidth, contentHeight)
		if m.height > 0 && lipgloss.Height(modal) < bodyAvailH {
			body = lipgloss.Place(contentWidth, bodyAvailH, lipgloss.Center, lipgloss.Center, modal)
		} else {
			body = modal
		}
	} else {
		body = m.renderBody(contentWidth, contentHeight, bodyAvailH)
		if m.height > 0 {
			actualH := lipgloss.Height(body)
			if actualH < bodyAvailH {
				body += strings.Repeat("\n", bodyAvailH-actualH)
			}
		}
	}

	return topBlock + "\n" + body + "\n" + bottomBlock
}

func (m Model) renderTooSmall() string {
	msg := fmt.Sprintf(
		"DENVORA SENTINEL — %s\nTerminal too small (%dx%d).\nResize to at least %dx%d or run:\n  dvs check . | dvs --help | dvs version",
		brandSlogan, m.width, m.height, minTerminalWidth, minTerminalHeight,
	)
	return m.theme.Text.Render(msg)
}

func (m Model) renderStatusLine(width int) string {
	maxLen := max(width-12, 20)
	if m.errMsg != "" {
		return " " + m.theme.SevCritical.Render("Error: "+truncateLine(styles.SanitizeText(m.errMsg), maxLen))
	}
	if m.statusMsg != "" {
		return " " + m.theme.Muted.Render(truncateLine(styles.SanitizeText(m.statusMsg), maxLen))
	}
	if m.snapshot.Notice != "" {
		return " " + m.theme.Muted.Render(truncateLine(styles.SanitizeText(m.snapshot.Notice), maxLen))
	}
	return ""
}

func (m Model) renderHeader(width, height int) string {
	ver := strings.TrimPrefix(m.version, "v")
	if ver == "" {
		ver = "1.5.3"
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
	barFill := max((implemented*8)/totalMods, 0)
	bar := strings.Repeat("█", barFill) + strings.Repeat("░", 8-barFill)
	if m.theme.NoColor {
		bar = strings.Repeat("#", barFill) + strings.Repeat("-", 8-barFill)
	}

	innerW := max(width-2, 24)

	if height < 20 || width < 60 {
		left := m.theme.Brand.Render("DENVORA SENTINEL") + m.theme.Muted.Render(" v"+ver)
		if width >= 72 {
			left += m.theme.Muted.Render(" — " + brandSlogan)
		}
		right := m.theme.Ready.Render(readyDot)
		gap := max(innerW-lipgloss.Width(left)-lipgloss.Width(right), 1)
		return m.theme.Header.Width(width).Render(left + strings.Repeat(" ", gap) + right)
	}

	if width < wideBreakpoint || height < 27 {
		emblem := "[D]"
		if !m.theme.NoColor {
			emblem = "[◆]"
		}
		topLeft := m.theme.Brand.Render(emblem+" DENVORA SENTINEL") + m.theme.Muted.Render("  CLI v"+ver)
		topRight := m.theme.Ready.Render(readyDot)
		topGap := max(innerW-lipgloss.Width(topLeft)-lipgloss.Width(topRight), 1)

		target := styles.TruncatePath(m.snapshot.Target, max(innerW-46, 12))
		if target == "" {
			target = "."
		}
		botLeft := m.theme.Muted.Render(brandSlogan)
		botRight := m.theme.Muted.Render(fmt.Sprintf("Target: %s | Mods [%s] %d%%", target, bar, pct))
		botGap := max(innerW-lipgloss.Width(botLeft)-lipgloss.Width(botRight), 1)

		lines := topLeft + strings.Repeat(" ", topGap) + topRight + "\n" +
			botLeft + strings.Repeat(" ", botGap) + botRight
		return m.theme.Header.Width(width).Render(lines)
	}

	var logoRows []string
	if m.theme.NoColor {
		logoRows = []string{
			" /--\\  |  ____  _____ _   ___     _____  ____    _    ",
			" | *|  | |  _ \\| ____| \\ | \\ \\   / / _ \\|  _ \\  / \\   ",
			" \\--/  | |____/|_____|_|\\__| \\_/  \\___/|_| \\_/_/ \\_\\  ",
			"       | S E N T I N E L  --  " + brandSlogan,
		}
	} else {
		logoRows = []string{
			m.theme.LogoTop.Render(" ▄▀▀█▄  │  ████▄  █████ ███  ██ ██   ██  ████  █████▄   █████ "),
			m.theme.LogoMid.Render(" █  ◆ █ │  ██  ██ ██▄▄  ████ ██ ██   ██ ██  ██ ██▄▄██▀ ██▄▄▄██"),
			m.theme.LogoBot.Render(" ▀▄▄█▀  │  ████▀  ██▄▄▄ ██ ████  ▀███▀   ████  ██  ██  ██   ██"),
			m.theme.LogoMid.Render("        │  S  E  N  T  I  N  E  L   ") + m.theme.Muted.Render("·  "+brandSlogan),
		}
	}

	leftBlock := strings.Join(logoRows, "\n")
	availRight := max(innerW-lipgloss.Width(leftBlock)-2, 24)
	target := styles.TruncatePath(m.snapshot.Target, max(availRight-10, 12))
	if target == "" {
		target = "."
	}

	verLeft := m.theme.Brand.Render("CLI v" + ver)
	verGap := max(availRight-lipgloss.Width(verLeft)-lipgloss.Width(readyDot), 1)
	if verGap > 10 {
		verGap = 4
	}

	metaRows := []string{
		verLeft + strings.Repeat(" ", verGap) + m.theme.Ready.Render(readyDot),
		m.theme.Muted.Render("Target:  ") + m.theme.Text.Render(target),
		m.theme.Muted.Render("Scans:   ") + m.theme.Text.Render(fmt.Sprintf("%d recorded  |  Findings: %d", len(m.snapshot.RecentScans), m.snapshot.Summary.TotalFindings)),
		m.theme.Muted.Render("Modules: ") + m.theme.Text.Render(fmt.Sprintf("[%s] %d%% (%d/%d)", bar, pct, implemented, len(m.snapshot.Modules))),
	}

	rightBlock := strings.Join(metaRows, "\n")
	gap := max(innerW-lipgloss.Width(leftBlock)-lipgloss.Width(rightBlock), 2)
	joined := lipgloss.JoinHorizontal(lipgloss.Top, leftBlock, strings.Repeat(" ", gap), rightBlock)
	return m.theme.Header.Width(width).Render(joined)
}

func (m Model) renderNav(width, height int) string {
	shortTitles := []string{"Dash", "Find", "Scans", "Domain", "Mods", "Reports", "Config"}

	renderTabs := func(titles []string) string {
		var tabs []string
		for i, title := range titles {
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
		return lipgloss.JoinHorizontal(lipgloss.Top, tabs...)
	}

	if height >= 21 {
		row := renderTabs(tabTitles)
		if lipgloss.Width(row) <= width {
			return row
		}
		compactRow := renderTabs(shortTitles)
		if lipgloss.Width(compactRow) <= width {
			return compactRow
		}
	}

	var inline []string
	for i, title := range shortTitles {
		label := fmt.Sprintf("[%d %s]", i+1, title)
		if Tab(i) == m.activeTab {
			label = fmt.Sprintf("[%d*%s]", i+1, title)
			inline = append(inline, m.theme.Brand.Render(label))
		} else {
			inline = append(inline, m.theme.Muted.Render(label))
		}
	}
	bar := " " + strings.Join(inline, " ")
	if lipgloss.Width(bar) <= width {
		return bar
	}
	return fmt.Sprintf(" [%d/%d] %s  (1-7 switch)", int(m.activeTab)+1, len(tabTitles), tabTitles[m.activeTab])
}

func (m Model) renderBody(width, height, bodyAvailH int) string {
	switch m.activeTab {
	case TabDashboard:
		return m.renderDashboard(width, height, bodyAvailH)
	case TabFindings:
		return m.renderFindings(width, bodyAvailH)
	case TabScans:
		return m.renderScans(width, bodyAvailH)
	case TabDomain:
		return m.renderDomain(width, bodyAvailH)
	case TabModules:
		return m.renderModules(width, bodyAvailH)
	case TabReports:
		return m.renderReports(width, bodyAvailH)
	case TabSettings:
		return m.renderSettings(width, bodyAvailH)
	default:
		return m.renderDashboard(width, height, bodyAvailH)
	}
}

func (m Model) renderDashboard(width, height, bodyAvailH int) string {
	fullW := max(width-2, 24)

	target := styles.TruncatePath(m.snapshot.Target, max(width-36, 16))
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

	overview := strings.Join([]string{
		m.theme.PanelTitle.Render("SCAN OVERVIEW"),
		fmt.Sprintf("Scans:    %d", len(m.snapshot.RecentScans)),
		fmt.Sprintf("Findings: %d", m.snapshot.Summary.TotalFindings),
		fmt.Sprintf("Files:    %d scanned", m.snapshot.Summary.FilesScanned),
		fmt.Sprintf("Skipped:  %d", m.snapshot.Summary.FilesSkipped),
		fmt.Sprintf("Target:   %s", styles.TruncatePath(target, 18)),
	}, "\n")

	sev := strings.Join([]string{
		m.theme.PanelTitle.Render(sevTitle),
		fmt.Sprintf("%s %d", m.theme.SeverityLabel("critical"), m.snapshot.Summary.BySeverity.Critical),
		fmt.Sprintf("%s %d", m.theme.SeverityLabel("high"), m.snapshot.Summary.BySeverity.High),
		fmt.Sprintf("%s  %d", m.theme.SeverityLabel("medium"), m.snapshot.Summary.BySeverity.Medium),
		fmt.Sprintf("%s  %d", m.theme.SeverityLabel("low"), m.snapshot.Summary.BySeverity.Low),
		fmt.Sprintf("%s %d", m.theme.SeverityLabel("info"), m.snapshot.Summary.BySeverity.Info),
	}, "\n")

	compactCards := height < 28
	maxModRows := 7
	if compactCards {
		maxModRows = 4
	}
	var modLines []string
	modLines = append(modLines, m.theme.PanelTitle.Render("MODULES"))
	for i, mod := range m.snapshot.Modules {
		if i >= maxModRows {
			if len(m.snapshot.Modules) > maxModRows {
				modLines = append(modLines, m.theme.Muted.Render(fmt.Sprintf("+%d more (tab 5)", len(m.snapshot.Modules)-maxModRows)))
			}
			break
		}
		stateTag := "ON"
		if mod.Status != "implemented" {
			stateTag = strings.ToUpper(string(mod.Status))
		} else if width >= wideBreakpoint {
			stateTag = "ACTIVE"
		}
		modLines = append(modLines, fmt.Sprintf("%-13s %s", mod.ID, stateTag))
	}
	mods := strings.Join(modLines, "\n")

	cardHeight := max(len(modLines), 6)
	var grid string
	switch {
	case width >= wideBreakpoint:
		avail := max(width-8, 60)
		w1 := avail / 3
		w2 := avail / 3
		w3 := avail - w1 - w2
		grid = lipgloss.JoinHorizontal(
			lipgloss.Top,
			m.theme.Panel.Width(w1).Height(cardHeight).Render(overview),
			" ",
			m.theme.Panel.Width(w2).Height(cardHeight).Render(sev),
			" ",
			m.theme.Panel.Width(w3).Height(cardHeight).Render(mods),
		)
	case width >= mediumBreakpoint:
		avail := max(width-5, 44)
		w1 := avail / 2
		w2 := avail - w1
		top := lipgloss.JoinHorizontal(
			lipgloss.Top,
			m.theme.Panel.Width(w1).Height(6).Render(overview),
			" ",
			m.theme.Panel.Width(w2).Height(6).Render(sev),
		)
		if compactCards {
			grid = top + "\n" + " " + m.theme.PanelTitle.Render("MODULES:") + m.theme.Muted.Render(truncateLine(
				fmt.Sprintf(" %d active (tab 5)  |  TARGET: %s (%s)", len(m.snapshot.Modules), target, modeLabel), fullW))
		} else {
			grid = top + "\n" + m.theme.Panel.Width(fullW).Render(mods)
		}
	default:
		if height < 22 {
			grid = m.theme.Panel.Width(fullW).Render(strings.Join([]string{
				m.theme.PanelTitle.Render("SCAN OVERVIEW"),
				fmt.Sprintf("Scans: %d  |  Findings: %d  |  Files: %d", len(m.snapshot.RecentScans), m.snapshot.Summary.TotalFindings, m.snapshot.Summary.FilesScanned),
				m.theme.PanelTitle.Render("MODULES: ") + fmt.Sprintf("%d active (see tab 5)", len(m.snapshot.Modules)),
			}, "\n"))
		} else {
			grid = strings.Join([]string{
				m.theme.Panel.Width(fullW).Render(overview),
				m.theme.Panel.Width(fullW).Render(sev),
				m.theme.Panel.Width(fullW).Render(mods),
			}, "\n")
		}
	}

	var scopeNote string
	if height < 26 {
		scopeNote = " " + m.theme.SevMedium.Render("SCOPE:") +
			m.theme.Muted.Render(truncateLine(" Authorized targets only (.dvsignore / --offline) | ? Help", max(width-10, 20)))
	} else {
		cliGuide := "CLI: dvs check <target> | dvs scan <path> | dvs sbom <path> | dvs update"
		warnText := "Only scan repositories, systems, and domains you own or are authorized to inspect."
		tipText := "Adjust scope via .dvsignore, --offline (no DNS/TLS/OSV/ThreatIntel probes), or dvs init."
		scopeLines := []string{
			m.theme.PanelTitle.Render("COMMAND GUIDE & SCOPE WARNING"),
			truncateLine(cliGuide, fullW-2),
			m.theme.SevMedium.Render("WARNING: ") + truncateLine(warnText, fullW-11),
			m.theme.Muted.Render(truncateLine(tipText, fullW-2)),
		}
		scopeNote = m.theme.Panel.Width(fullW).Render(strings.Join(scopeLines, "\n"))
	}

	gridH := lipgloss.Height(grid)
	scopeH := lipgloss.Height(scopeNote)
	metaLine := ""
	metaH := 0
	if height >= 26 {
		metaLine = " " + m.theme.Muted.Render(truncateLine(fmt.Sprintf("WORKSPACE: %s   |   MODE: %s", target, modeLabel), fullW))
		metaH = 1
	}

	// Stretch RECENT SCANS panel to absorb remaining vertical space cleanly down to Quick Input.
	recentOuterBudget := max(bodyAvailH-gridH-scopeH-metaH, 3)
	recentInnerH := max(recentOuterBudget-2, 1)
	maxRecent := max(recentInnerH-1, 1)
	if m.height == 0 {
		maxRecent = 5
		recentInnerH = 0
	}

	var recent []string
	recent = append(recent, m.theme.PanelTitle.Render(recentTitle))
	if len(m.snapshot.RecentScans) == 0 {
		recent = append(recent, m.theme.Muted.Render("No scan history yet. Press s to scan or d to check a domain/URL."))
	}
	pathColW := clamp(fullW-34, 14, 48)
	for i, sc := range m.snapshot.RecentScans {
		if i >= maxRecent {
			break
		}
		recent = append(recent, fmt.Sprintf("%-9s %-*s findings=%d",
			strings.ToUpper(string(sc.Status)),
			pathColW, styles.TruncatePath(sc.Target, pathColW),
			sc.FindingCount))
	}

	recentStyle := m.theme.Panel.Width(fullW)
	if recentInnerH > 0 {
		recentStyle = recentStyle.Height(recentInnerH)
	}
	recentBox := recentStyle.Render(strings.Join(recent, "\n"))

	if metaLine != "" {
		return metaLine + "\n" + grid + "\n" + recentBox + "\n" + scopeNote
	}
	return grid + "\n" + recentBox + "\n" + scopeNote
}

func (m Model) renderFindings(width, bodyAvailH int) string {
	fullW := max(width-2, 24)
	var lines []string
	searchLabel := "Filter (/): " + m.search.View()
	if !m.searching && m.search.Value() == "" {
		searchLabel = m.theme.Muted.Render("Press / to search by title, rule ID, or path")
	}
	lines = append(lines, searchLabel)

	list := m.filteredFindings()
	if len(list) == 0 {
		lines = append(lines, m.theme.Muted.Render("No findings match the current filter. Press Esc to clear."))
		style := m.theme.Panel.Width(fullW)
		if m.height > 0 {
			style = style.Height(max(bodyAvailH-2, 4))
		}
		return style.Render(strings.Join(lines, "\n"))
	}

	detailH := 0
	var detailBox string
	if m.showDetail && m.cursor >= 0 && m.cursor < len(list) {
		f := list[m.cursor]
		detail := strings.Join([]string{
			m.theme.PanelTitle.Render("FINDING DETAIL"),
			fmt.Sprintf("ID:          %s", f.ID),
			fmt.Sprintf("Rule/Module: %s (%s)", f.RuleID, f.Module),
			fmt.Sprintf("Severity:    %s   Confidence: %s", f.Severity, f.Confidence),
			fmt.Sprintf("Location:    %s:%d", styles.SanitizeText(f.Path), f.Line),
			fmt.Sprintf("Evidence:    %s", truncateLine(styles.SanitizeText(f.Evidence), fullW-16)),
			fmt.Sprintf("Remediation: %s", truncateLine(styles.SanitizeText(f.Remediation), fullW-16)),
		}, "\n")
		detailBox = m.theme.Panel.Width(fullW).Render(detail)
		detailH = lipgloss.Height(detailBox) + 1
	}

	listInnerH := max(bodyAvailH-detailH-2, 4)
	maxRows := max(listInnerH-3, 3)
	start, end := visibleWindow(m.cursor, len(list), maxRows)
	titleBudget := clamp(fullW-44, 16, 54)
	pathBudget := clamp(fullW-54, 12, 32)

	for i := start; i < end; i++ {
		f := list[i]
		prefix := "  "
		if i == m.cursor {
			prefix = "> "
		}
		row := fmt.Sprintf("%s%s %-11s %s (%s:%d)",
			prefix,
			m.theme.SeverityLabel(f.Severity),
			f.RuleID,
			truncateLine(styles.SanitizeText(f.Title), titleBudget),
			styles.TruncatePath(f.Path, pathBudget),
			f.Line,
		)
		if i == m.cursor {
			row = m.theme.SelectedRow.Render(row)
		}
		lines = append(lines, row)
	}
	if end < len(list) || start > 0 {
		lines = append(lines, m.theme.Muted.Render(fmt.Sprintf("Showing %d-%d of %d findings (Up/Down scroll, Enter detail)", start+1, end, len(list))))
	}

	panelStyle := m.theme.Panel.Width(fullW)
	if m.height > 0 {
		panelStyle = panelStyle.Height(listInnerH)
	}
	out := panelStyle.Render(strings.Join(lines, "\n"))
	if detailBox != "" {
		out += "\n" + detailBox
	}
	return out
}

func (m Model) renderScans(width, bodyAvailH int) string {
	fullW := max(width-2, 24)
	var lines []string
	scansTitle := "SCAN HISTORY"
	if m.snapshot.UsingSampleData {
		scansTitle = "SCAN HISTORY (SAMPLE PREVIEW)"
	}
	lines = append(lines, m.theme.PanelTitle.Render(scansTitle))
	if len(m.snapshot.RecentScans) == 0 {
		lines = append(lines, m.theme.Muted.Render("No scans recorded yet. Press s or r to start a scan."))
	} else {
		maxRows := max(bodyAvailH-4, 4)
		start, end := visibleWindow(m.cursor, len(m.snapshot.RecentScans), maxRows)
		pathW := clamp(fullW-48, 12, 42)
		for i := start; i < end; i++ {
			sc := m.snapshot.RecentScans[i]
			prefix := "  "
			if i == m.cursor {
				prefix = "> "
			}
			row := fmt.Sprintf("%s%-14s %-9s target=%-*s findings=%d (%dms)",
				prefix, sc.ID, strings.ToUpper(string(sc.Status)),
				pathW, styles.TruncatePath(sc.Target, pathW), sc.FindingCount, sc.DurationMs)
			if i == m.cursor {
				row = m.theme.SelectedRow.Render(row)
			}
			lines = append(lines, row)
		}
	}
	style := m.theme.Panel.Width(fullW)
	if m.height > 0 {
		style = style.Height(max(bodyAvailH-2, 4))
	}
	return style.Render(strings.Join(lines, "\n"))
}

func (m Model) renderDomain(width, bodyAvailH int) string {
	fullW := max(width-2, 24)
	innerTextW := max(fullW-4, 20)
	var lines []string
	lines = append(lines, m.theme.PanelTitle.Render("DOMAIN & URL SAFETY INSPECTOR"))

	if m.domainEditing {
		lines = append(lines, "Target (d): "+m.domainInput.View())
	} else {
		lines = append(lines, m.theme.Muted.Render("Press d to inspect any domain/URL  |  Up/Down scroll details  |  CLI: dvs check <host|url>"))
	}

	da := m.snapshot.DomainAssessment
	if da == nil {
		lines = append(lines,
			"",
			m.theme.Muted.Render("No domain or URL has been inspected in this session yet."),
			m.theme.Muted.Render("Tip: Press `d`, type e.g. `https://example.com` or `github.com`, then press Enter."),
		)
		style := m.theme.Panel.Width(fullW)
		if m.height > 0 {
			style = style.Height(max(bodyAvailH-2, 6))
		}
		return style.Render(strings.Join(lines, "\n"))
	}

	var reportLines []string
	reportLines = append(reportLines,
		fmt.Sprintf("Target:   %s (%s)", styles.SanitizeText(da.Target), styles.SanitizeText(da.Kind)),
		fmt.Sprintf("Verdict:  %s   Risk Score: %d/100", m.domainVerdictLabel(da.Verdict), da.RiskScore),
	)
	if len(da.ResolvedIPs) > 0 {
		reportLines = append(reportLines, fmt.Sprintf("IPs:      %s", truncateLine(styles.SanitizeText(strings.Join(da.ResolvedIPs, ", ")), innerTextW-10)))
	}
	if da.FinalURL != "" && da.FinalURL != da.Target {
		reportLines = append(reportLines, fmt.Sprintf("Final:    %s", truncateLine(styles.SanitizeText(da.FinalURL), innerTextW-10)))
	}
	if len(da.RedirectChain) > 0 {
		reportLines = append(reportLines, fmt.Sprintf("Chain:    %s", truncateLine(styles.SanitizeText(strings.Join(da.RedirectChain, " -> ")), innerTextW-10)))
	}

	if len(da.Engines) > 0 {
		reportLines = append(reportLines, "", m.theme.PanelTitle.Render("ENGINE BREAKDOWN & EVIDENCE"))
		for _, eng := range da.Engines {
			badge := m.engineStatusLabel(eng.Status)
			summaryLine := fmt.Sprintf("  %-11s %s %s", eng.Name, badge, styles.SanitizeText(eng.Summary))
			if eng.ScoreImpact > 0 {
				summaryLine += fmt.Sprintf(" (+%d risk, %dms)", eng.ScoreImpact, eng.DurationMs)
			} else if eng.DurationMs > 0 {
				summaryLine += fmt.Sprintf(" (%dms)", eng.DurationMs)
			}
			for _, wLine := range wrapText(summaryLine, innerTextW) {
				reportLines = append(reportLines, wLine)
			}
			for _, d := range eng.Details {
				for _, wLine := range wrapText("      - "+styles.SanitizeText(d), innerTextW) {
					reportLines = append(reportLines, m.theme.Muted.Render(wLine))
				}
			}
		}
	}

	domFindings := m.domainRelatedFindings(da.Target)
	reportLines = append(reportLines, "", m.theme.PanelTitle.Render(fmt.Sprintf("DETECTED SECURITY FINDINGS & REMEDIATION (%d)", len(domFindings))))
	if len(domFindings) == 0 {
		reportLines = append(reportLines, "  "+m.theme.Ready.Render("No suspicious indicators or vulnerabilities flagged across inspected engines."))
	} else {
		for _, f := range domFindings {
			head := fmt.Sprintf("  %s %s — %s", m.theme.SeverityLabel(f.Severity), f.RuleID, styles.SanitizeText(f.Title))
			for _, wLine := range wrapText(head, innerTextW) {
				reportLines = append(reportLines, wLine)
			}
			if f.Evidence != "" {
				for _, wLine := range wrapText("      Evidence: "+styles.SanitizeText(f.Evidence), innerTextW) {
					reportLines = append(reportLines, m.theme.Muted.Render(wLine))
				}
			}
			if f.Remediation != "" {
				for _, wLine := range wrapText("      Fix:      "+styles.SanitizeText(f.Remediation), innerTextW) {
					reportLines = append(reportLines, wLine)
				}
			}
		}
	}

	if len(da.TechStack) > 0 {
		reportLines = append(reportLines, "", m.theme.PanelTitle.Render("DETECTED INFRASTRUCTURE & TECH CLUES"))
		for _, t := range da.TechStack {
			line := fmt.Sprintf("  %-16s %-20s %s",
				styles.SanitizeText(t.Name),
				"["+styles.SanitizeText(t.Category)+"]",
				styles.SanitizeText(t.Evidence))
			for _, wLine := range wrapText(line, innerTextW) {
				reportLines = append(reportLines, wLine)
			}
		}
	}

	// Scrollable window inside Domain panel so rich details fit cleanly inside any terminal height.
	innerPanelH := max(bodyAvailH-2, 8)
	if m.height == 0 {
		lines = append(lines, "")
		lines = append(lines, reportLines...)
		return m.theme.Panel.Width(fullW).Render(strings.Join(lines, "\n"))
	}

	fixedHeaderLines := len(lines) + 1 // +1 for blank separator line
	availReportRows := max(innerPanelH-fixedHeaderLines-1, 3)
	if len(reportLines) <= availReportRows {
		lines = append(lines, "")
		lines = append(lines, reportLines...)
	} else {
		start := clamp(m.domainScroll, 0, len(reportLines)-availReportRows)
		end := min(start+availReportRows, len(reportLines))
		lines = append(lines, m.theme.Muted.Render(fmt.Sprintf("Lines %d-%d of %d (Up/Down/PgUp/PgDn to scroll)", start+1, end, len(reportLines))))
		lines = append(lines, reportLines[start:end]...)
	}

	return m.theme.Panel.Width(fullW).Height(innerPanelH).Render(strings.Join(lines, "\n"))
}

func (m Model) domainRelatedFindings(target string) []findings.Finding {
	if len(m.snapshot.Findings) == 0 {
		return nil
	}
	var matched []findings.Finding
	for _, f := range m.snapshot.Findings {
		if f.Module == "domain" || (target != "" && strings.EqualFold(f.Path, target)) {
			matched = append(matched, f)
		}
	}
	return matched
}

func (m Model) engineStatusLabel(status string) string {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "PASS":
		return m.theme.Ready.Render("[PASS]       ")
	case "WARN":
		return m.theme.SeverityLabel("medium") + "        "
	case "FAIL":
		return m.theme.SeverityLabel("critical") + "       "
	default:
		return m.theme.Muted.Render(fmt.Sprintf("[%-11s]", strings.ToUpper(status)))
	}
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

func (m Model) renderModules(width, bodyAvailH int) string {
	fullW := max(width-2, 24)
	var lines []string
	lines = append(lines, m.theme.PanelTitle.Render("SECURITY MODULES"))
	descW := clamp(fullW-40, 14, 90)
	maxRows := max(bodyAvailH-4, 4)
	start, end := visibleWindow(m.cursor, len(m.snapshot.Modules), maxRows)
	for i := start; i < end; i++ {
		mod := m.snapshot.Modules[i]
		prefix := "  "
		if i == m.cursor {
			prefix = "> "
		}
		row := fmt.Sprintf("%s%-13s [%-4s] %-11s %s",
			prefix, mod.ID, mod.TargetVersion, strings.ToUpper(string(mod.Status)),
			truncateLine(mod.Description, descW))
		if i == m.cursor {
			row = m.theme.SelectedRow.Render(row)
		}
		lines = append(lines, row)
	}
	style := m.theme.Panel.Width(fullW)
	if m.height > 0 {
		style = style.Height(max(bodyAvailH-2, 4))
	}
	return style.Render(strings.Join(lines, "\n"))
}

func (m Model) renderReports(width, bodyAvailH int) string {
	fullW := max(width-2, 24)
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
	style := m.theme.Panel.Width(fullW)
	if m.height > 0 {
		style = style.Height(max(bodyAvailH-2, 6))
	}
	return style.Render(strings.Join(lines, "\n"))
}

func (m Model) renderSettings(width, bodyAvailH int) string {
	fullW := max(width-2, 24)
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
		fmt.Sprintf("Source:          %s", styles.TruncatePath(src, max(fullW-20, 14))),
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
	style := m.theme.Panel.Width(fullW)
	if m.height > 0 {
		style = style.Height(max(bodyAvailH-2, 6))
	}
	return style.Render(strings.Join(lines, "\n"))
}

func (m Model) renderHelpModal(width, height int) string {
	lines := []string{
		m.theme.PanelTitle.Render("KEYBOARD SHORTCUTS"),
		"  1 - 7             Jump directly to Dashboard..Settings",
		"  Tab / Left/Right  Switch tabs",
		"  Up/Down / j / k   Move list selection / scroll Domain report",
		"  Enter             Open details / submit prompt",
		"  /                 Search findings",
		"  d                 Inspect domain or URL safety",
		"  s / r             Run local workspace scan",
		"  ?                 Toggle help overlay",
		"  Esc               Close overlay / clear filter",
		"  q / Ctrl+C        Quit Denvora Sentinel",
		"",
		m.theme.PanelTitle.Render("CLI COMMAND QUICK GUIDE"),
		"  dvs check <target>        Auto-detect path, domain, or URL",
		"  dvs scan <dir>            Secrets, Config, Deps & Go AST SAST",
		"  dvs domain <host>         Domain/URL safety + Threat-Intel",
		"  dvs sbom <dir>            Export CycloneDX / SPDX SBOM",
		"  dvs update [--check]      Self-update to latest release",
		"",
		m.theme.PanelTitle.Render("SCOPE & AUTHORIZATION WARNING"),
		"  Only scan repositories, apps, and domains you own or have",
		"  explicit authorization to inspect. Narrow scope via .dvsignore,",
		"  --offline (no live network probes), or --max-file-size.",
	}
	if height > 0 && height < 24 {
		lines = []string{
			m.theme.PanelTitle.Render("KEYBOARD SHORTCUTS"),
			"  1-7 Tabs | s/r Scan | d Domain | / Search | Enter Detail | ? Help | q Quit",
			"",
			m.theme.PanelTitle.Render("CLI COMMAND QUICK GUIDE"),
			"  dvs check <target> | dvs scan | dvs domain | dvs sbom | dvs update",
			"",
			m.theme.PanelTitle.Render("SCOPE & AUTHORIZATION WARNING"),
			"  Scan only authorized targets (.dvsignore / --offline / --exclude).",
		}
	}
	modalW := clamp(width-4, 34, 78)
	return m.theme.Modal.Width(modalW).Render(strings.Join(lines, "\n"))
}

func (m Model) renderQuickBar(width int) string {
	fullW := max(width-2, 24)
	var body string
	switch {
	case m.domainEditing:
		body = m.theme.Brand.Render("CHECK DOMAIN/URL: ") + m.domainInput.View() + "  " + m.theme.Muted.Render("[Enter run | Esc cancel]")
	case m.searching:
		body = m.theme.Brand.Render("FILTER (/): ") + m.search.View() + "  " + m.theme.Muted.Render("[Enter apply | Esc clear]")
	default:
		if m.height > 0 && m.height < 22 {
			return " " + m.theme.Muted.Render("Quick > ") +
				m.theme.Text.Render("d") + m.theme.Muted.Render(" Domain  ") +
				m.theme.Text.Render("s") + m.theme.Muted.Render(" Scan  ") +
				m.theme.Text.Render("/") + m.theme.Muted.Render(" Search  ") +
				m.theme.Text.Render("?") + m.theme.Muted.Render(" Help")
		}
		if width < 108 {
			body = m.theme.Muted.Render("Quick > ") +
				m.theme.Text.Render("d") + m.theme.Muted.Render(" Domain  ") +
				m.theme.Text.Render("s") + m.theme.Muted.Render(" Scan  ") +
				m.theme.Text.Render("/") + m.theme.Muted.Render(" Search  ") +
				m.theme.Text.Render("?") + m.theme.Muted.Render(" Help")
		} else {
			body = m.theme.Muted.Render("Quick Input > Press ") +
				m.theme.Text.Render("d") + m.theme.Muted.Render(" check domain/URL  |  ") +
				m.theme.Text.Render("s") + m.theme.Muted.Render(" scan workspace  |  ") +
				m.theme.Text.Render("/") + m.theme.Muted.Render(" search findings  |  ") +
				m.theme.Text.Render("?") + m.theme.Muted.Render(" commands & scope")
		}
	}
	return m.theme.PromptBox.Width(fullW).Render(body)
}

func (m Model) renderFooter(width int) string {
	hints := "1-7 Tabs  |  s Scan  |  d Check Domain/URL  |  / Search  |  Enter Details  |  ? Help  |  q Quit"
	if width < 92 {
		hints = "1-7 Tabs | s Scan | d Domain | / Search | ? Help | q Quit"
	}
	if width < 60 {
		hints = "1-7 Tabs | s Scan | d Domain | ? Help | q Quit"
	}
	return m.theme.Footer.Width(width).Render(hints)
}

func truncateLine(s string, maxLen int) string {
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return s[:maxLen]
	}
	return s[:maxLen-3] + "..."
}

func wrapText(s string, maxLen int) []string {
	if maxLen <= 12 || len(s) <= maxLen {
		return []string{s}
	}
	var out []string
	rem := s
	for len(rem) > maxLen {
		cut := strings.LastIndexByte(rem[:maxLen], ' ')
		if cut <= 12 {
			cut = maxLen
		}
		out = append(out, rem[:cut])
		rem = "        " + strings.TrimLeft(rem[cut:], " ")
	}
	if rem != "" {
		out = append(out, rem)
	}
	return out
}

func clamp(v, lo, hi int) int {
	if hi < lo {
		return lo
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func visibleWindow(cursor, total, maxRows int) (int, int) {
	if total <= 0 || maxRows <= 0 {
		return 0, 0
	}
	if total <= maxRows {
		return 0, total
	}
	start := max(cursor-maxRows/2, 0)
	if start+maxRows > total {
		start = total - maxRows
	}
	return start, start + maxRows
}
