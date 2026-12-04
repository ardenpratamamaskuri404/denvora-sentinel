// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package styles defines the obsidian-monochrome Lipgloss theme and control-char
// sanitization helpers for the Denvora Sentinel terminal UI.
package styles

import (
	"strings"
	"unicode"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/charmbracelet/lipgloss"
)

// Obsidian-platinum monochrome palette aligned with Denvora Sentinel brand identity.
const (
	ColorBackground  = "#0B0D10"
	ColorDeepSurface = "#0E1117"
	ColorSurface     = "#14181F"
	ColorElevated    = "#1C222B"
	ColorText        = "#ECEFF4"
	ColorPlatinum    = "#F8FAFC"
	ColorSilver      = "#C8CDD5"
	ColorSteel       = "#7D8694"
	ColorMuted       = "#949CA8"
	ColorBorder      = "#2A313D"
	ColorReady       = "#65D66E"
	ColorCritical    = "#F05B5B"
	ColorHigh        = "#F08A4B"
	ColorMedium      = "#E6C45A"
	ColorLow         = "#63A9E8"
)

// Theme holds all Lipgloss styles with NO_COLOR support.
type Theme struct {
	NoColor     bool
	Header      lipgloss.Style
	Brand       lipgloss.Style
	LogoTop     lipgloss.Style
	LogoMid     lipgloss.Style
	LogoBot     lipgloss.Style
	Ready       lipgloss.Style
	NavActive   lipgloss.Style
	NavInactive lipgloss.Style
	Panel       lipgloss.Style
	PanelTitle  lipgloss.Style
	PromptBox   lipgloss.Style
	Banner      lipgloss.Style
	Muted       lipgloss.Style
	Text        lipgloss.Style
	SelectedRow lipgloss.Style
	Footer      lipgloss.Style
	Modal       lipgloss.Style
	SevCritical lipgloss.Style
	SevHigh     lipgloss.Style
	SevMedium   lipgloss.Style
	SevLow      lipgloss.Style
	SevInfo     lipgloss.Style
}

// NewTheme builds a Theme respecting noColor for ANSI-free rendering.
func NewTheme(noColor bool) Theme {
	if noColor {
		plain := lipgloss.NewStyle()
		bold := lipgloss.NewStyle()
		return Theme{
			NoColor:     true,
			Header:      plain,
			Brand:       bold,
			LogoTop:     bold,
			LogoMid:     bold,
			LogoBot:     plain,
			Ready:       plain,
			NavActive:   lipgloss.NewStyle().Border(lipgloss.ASCIIBorder()).Padding(0, 1),
			NavInactive: lipgloss.NewStyle().Border(lipgloss.ASCIIBorder()).Padding(0, 1),
			Panel:       lipgloss.NewStyle().Border(lipgloss.ASCIIBorder()).Padding(0, 1),
			PanelTitle:  bold,
			PromptBox:   lipgloss.NewStyle().Border(lipgloss.ASCIIBorder()).Padding(0, 1),
			Banner:      plain,
			Muted:       plain,
			Text:        plain,
			SelectedRow: bold,
			Footer:      plain,
			Modal:       lipgloss.NewStyle().Border(lipgloss.ASCIIBorder()).Padding(1, 2),
			SevCritical: bold,
			SevHigh:     bold,
			SevMedium:   plain,
			SevLow:      plain,
			SevInfo:     plain,
		}
	}

	return Theme{
		NoColor:     false,
		Header:      lipgloss.NewStyle().Background(lipgloss.Color(ColorDeepSurface)).Foreground(lipgloss.Color(ColorText)).BorderBottom(true).BorderStyle(lipgloss.NormalBorder()).BorderForeground(lipgloss.Color(ColorBorder)).Padding(0, 1),
		Brand:       lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorPlatinum)),
		LogoTop:     lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorPlatinum)),
		LogoMid:     lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorSilver)),
		LogoBot:     lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorSteel)),
		Ready:       lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorReady)),
		NavActive:   lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorPlatinum)).Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color(ColorSilver)).Background(lipgloss.Color(ColorElevated)).Padding(0, 1),
		NavInactive: lipgloss.NewStyle().Foreground(lipgloss.Color(ColorMuted)).Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color(ColorBorder)).Padding(0, 1),
		Panel:       lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color(ColorBorder)).Background(lipgloss.Color(ColorSurface)).Foreground(lipgloss.Color(ColorText)).Padding(0, 1),
		PanelTitle:  lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorSilver)),
		PromptBox:   lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color(ColorSteel)).Background(lipgloss.Color(ColorDeepSurface)).Foreground(lipgloss.Color(ColorText)).Padding(0, 1),
		Banner:      lipgloss.NewStyle().Foreground(lipgloss.Color(ColorSilver)).Background(lipgloss.Color(ColorElevated)).Padding(0, 1),
		Muted:       lipgloss.NewStyle().Foreground(lipgloss.Color(ColorMuted)),
		Text:        lipgloss.NewStyle().Foreground(lipgloss.Color(ColorText)),
		SelectedRow: lipgloss.NewStyle().Bold(true).Background(lipgloss.Color(ColorElevated)).Foreground(lipgloss.Color(ColorPlatinum)),
		Footer:      lipgloss.NewStyle().Foreground(lipgloss.Color(ColorMuted)).Background(lipgloss.Color(ColorDeepSurface)).Padding(0, 1),
		Modal:       lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color(ColorSilver)).Background(lipgloss.Color(ColorElevated)).Foreground(lipgloss.Color(ColorText)).Padding(1, 2),
		SevCritical: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorCritical)),
		SevHigh:     lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorHigh)),
		SevMedium:   lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(ColorMedium)),
		SevLow:      lipgloss.NewStyle().Foreground(lipgloss.Color(ColorLow)),
		SevInfo:     lipgloss.NewStyle().Foreground(lipgloss.Color(ColorMuted)),
	}
}

// SeverityLabel returns an accessible text tag paired with semantic styling.
func (t Theme) SeverityLabel(sev findings.Severity) string {
	switch sev {
	case findings.SeverityCritical:
		return t.SevCritical.Render("[CRIT]")
	case findings.SeverityHigh:
		return t.SevHigh.Render("[HIGH]")
	case findings.SeverityMedium:
		return t.SevMedium.Render("[MED]")
	case findings.SeverityLow:
		return t.SevLow.Render("[LOW]")
	case findings.SeverityInfo:
		return t.SevInfo.Render("[INFO]")
	default:
		return t.Muted.Render("[UNK]")
	}
}

// SanitizeText strips ASCII control characters and escape sequences from
// untrusted file paths and evidence strings prior to terminal rendering.
func SanitizeText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\t' || r == '\n' || r == '\r' {
			b.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// TruncatePath shortens long paths from the left while preserving filename context.
func TruncatePath(path string, maxLen int) string {
	clean := SanitizeText(path)
	if maxLen <= 0 || len(clean) <= maxLen {
		return clean
	}
	if maxLen <= 3 {
		return clean[:maxLen]
	}
	return "..." + clean[len(clean)-(maxLen-3):]
}
