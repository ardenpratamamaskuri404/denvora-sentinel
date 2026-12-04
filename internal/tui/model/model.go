// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package model implements the Bubble Tea application shell for Denvora Sentinel.
package model

import (
	"context"
	"errors"
	"io"
	"strings"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/app"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/tui/styles"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
)

// Tab identifies top-level TUI views.
type Tab int

// Top-level navigation tabs in the interactive TUI.
const (
	TabDashboard Tab = iota
	TabFindings
	TabScans
	TabDomain
	TabModules
	TabReports
	TabSettings
)

var tabTitles = []string{
	"Dashboard",
	"Findings",
	"Scans",
	"Domain",
	"Modules",
	"Reports",
	"Settings",
}

const (
	minTerminalWidth  = 44
	minTerminalHeight = 14
	wideBreakpoint    = 100
	mediumBreakpoint  = 68
)

type snapshotMsg struct {
	snap app.DashboardSnapshot
	err  error
}

type scanAttemptMsg struct {
	err error
}

// Model is the root Bubble Tea application model.
type Model struct {
	ctx           context.Context
	svc           app.Service
	version       string
	theme         styles.Theme
	activeTab     Tab
	width         int
	height        int
	showHelp      bool
	searching     bool
	domainEditing bool
	showDetail    bool
	cursor        int
	domainScroll  int
	search        textinput.Model
	domainInput   textinput.Model
	snapshot      app.DashboardSnapshot
	statusMsg     string
	errMsg        string
}

// New constructs an initialized TUI Model ready for Bubble Tea execution or testing.
func New(ctx context.Context, svc app.Service, versionStr string, noColor bool) Model {
	if ctx == nil {
		ctx = context.Background()
	}
	ti := textinput.New()
	ti.Placeholder = "Filter by title, rule ID, or path..."
	ti.CharLimit = 80
	ti.Width = 36

	di := textinput.New()
	di.Placeholder = "Enter domain or URL (e.g. example.com or https://...)..."
	di.CharLimit = 200
	di.Width = 48

	return Model{
		ctx:         ctx,
		svc:         svc,
		version:     versionStr,
		theme:       styles.NewTheme(noColor),
		width:       100,
		height:      30,
		search:      ti,
		domainInput: di,
	}
}

// Init loads the initial dashboard snapshot from the shared application service.
func (m Model) Init() tea.Cmd {
	return m.loadSnapshotCmd()
}

func (m Model) loadSnapshotCmd() tea.Cmd {
	return func() tea.Msg {
		if m.svc == nil {
			return snapshotMsg{err: errors.New("application service unavailable")}
		}
		snap, err := m.svc.Snapshot(m.ctx)
		return snapshotMsg{snap: snap, err: err}
	}
}

func (m Model) attemptScanCmd() tea.Cmd {
	return func() tea.Msg {
		if m.svc == nil {
			return scanAttemptMsg{err: errors.New("application service unavailable")}
		}
		_, err := m.svc.StartScan(m.ctx, app.ScanRequest{
			Target: m.snapshot.Target,
		})
		return scanAttemptMsg{err: err}
	}
}

func (m Model) attemptDomainScanCmd(raw string) tea.Cmd {
	target := strings.TrimSpace(raw)
	return func() tea.Msg {
		if m.svc == nil {
			return scanAttemptMsg{err: errors.New("application service unavailable")}
		}
		_, err := m.svc.StartScan(m.ctx, app.ScanRequest{
			Target:  target,
			Modules: []string{"domain"},
		})
		return scanAttemptMsg{err: err}
	}
}

// Update handles terminal resize, snapshots, and keyboard navigation.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		return m, nil

	case snapshotMsg:
		if msg.err != nil {
			m.errMsg = msg.err.Error()
			return m, nil
		}
		m.snapshot = msg.snap
		m.errMsg = ""
		return m, nil

	case scanAttemptMsg:
		if msg.err != nil {
			m.statusMsg = styles.SanitizeText(msg.err.Error())
			return m, nil
		}
		m.statusMsg = "Scan completed."
		return m, m.loadSnapshotCmd()

	case tea.KeyMsg:
		if m.searching {
			return m.handleSearchKey(msg)
		}
		if m.domainEditing {
			return m.handleDomainInputKey(msg)
		}
		return m.handleKey(msg)
	}
	return m, nil
}

func (m Model) handleDomainInputKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyEsc:
		m.domainEditing = false
		m.domainInput.Blur()
		return m, nil
	case tea.KeyEnter:
		val := strings.TrimSpace(m.domainInput.Value())
		m.domainEditing = false
		m.domainInput.Blur()
		if val == "" {
			return m, nil
		}
		m.statusMsg = "Inspecting domain/URL: " + styles.SanitizeText(val)
		m.domainScroll = 0
		return m, m.attemptDomainScanCmd(val)
	}
	var cmd tea.Cmd
	m.domainInput, cmd = m.domainInput.Update(msg)
	return m, cmd
}

func (m Model) handleSearchKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyEsc:
		m.searching = false
		m.search.Blur()
		m.search.SetValue("")
		m.cursor = 0
		return m, nil
	case tea.KeyEnter:
		m.searching = false
		m.search.Blur()
		m.cursor = 0
		return m, nil
	}
	var cmd tea.Cmd
	m.search, cmd = m.search.Update(msg)
	m.cursor = 0
	return m, cmd
}

func (m Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c", "q":
		if m.showHelp {
			m.showHelp = false
			return m, nil
		}
		return m, tea.Quit

	case "?":
		m.showHelp = !m.showHelp
		return m, nil

	case "esc":
		switch {
		case m.showHelp:
			m.showHelp = false
		case m.showDetail:
			m.showDetail = false
		case m.search.Value() != "":
			m.search.SetValue("")
			m.cursor = 0
		default:
			m.statusMsg = ""
		}
		return m, nil

	case "1", "2", "3", "4", "5", "6", "7":
		if !m.showHelp {
			idx := int(msg.String()[0] - '1')
			if idx >= 0 && idx < len(tabTitles) {
				m.activeTab = Tab(idx)
				m.cursor = 0
				m.domainScroll = 0
				m.showDetail = false
			}
		}
		return m, nil

	case "tab", "right":
		if !m.showHelp {
			m.activeTab = (m.activeTab + 1) % Tab(len(tabTitles))
			m.cursor = 0
			m.domainScroll = 0
			m.showDetail = false
		}
		return m, nil

	case "shift+tab", "left":
		if !m.showHelp {
			m.activeTab = (m.activeTab - 1 + Tab(len(tabTitles))) % Tab(len(tabTitles))
			m.cursor = 0
			m.domainScroll = 0
			m.showDetail = false
		}
		return m, nil

	case "up", "k":
		if m.activeTab == TabDomain {
			if m.domainScroll > 0 {
				m.domainScroll--
			}
			return m, nil
		}
		if m.cursor > 0 {
			m.cursor--
		}
		return m, nil

	case "down", "j":
		if m.activeTab == TabDomain {
			m.domainScroll++
			return m, nil
		}
		if maxIdx := m.currentListLen() - 1; m.cursor < maxIdx {
			m.cursor++
		}
		return m, nil

	case "pgup":
		if m.activeTab == TabDomain {
			m.domainScroll = max(m.domainScroll-6, 0)
		}
		return m, nil

	case "pgdown":
		if m.activeTab == TabDomain {
			m.domainScroll += 6
		}
		return m, nil

	case "enter":
		if m.activeTab == TabFindings || m.activeTab == TabScans {
			if m.currentListLen() > 0 {
				m.showDetail = !m.showDetail
			}
		}
		return m, nil

	case "/":
		m.activeTab = TabFindings
		m.searching = true
		m.showDetail = false
		m.search.Focus()
		return m, textinput.Blink

	case "d":
		m.activeTab = TabDomain
		m.domainEditing = true
		m.showDetail = false
		m.domainInput.Focus()
		return m, textinput.Blink

	case "r", "s":
		m.statusMsg = "Running local security scanners..."
		return m, m.attemptScanCmd()
	}

	return m, nil
}

func (m Model) currentListLen() int {
	switch m.activeTab {
	case TabFindings:
		return len(m.filteredFindings())
	case TabScans:
		return len(m.snapshot.RecentScans)
	case TabModules:
		return len(m.snapshot.Modules)
	default:
		return 0
	}
}

func (m Model) filteredFindings() []findings.Finding {
	q := strings.ToLower(strings.TrimSpace(m.search.Value()))
	if q == "" {
		return m.snapshot.Findings
	}
	var out []findings.Finding
	for _, f := range m.snapshot.Findings {
		if strings.Contains(strings.ToLower(f.Title), q) ||
			strings.Contains(strings.ToLower(f.RuleID), q) ||
			strings.Contains(strings.ToLower(f.Path), q) {
			out = append(out, f)
		}
	}
	return out
}

// Run launches the interactive Bubble Tea program on the provided streams.
func Run(ctx context.Context, svc app.Service, versionStr string, noColor bool, in io.Reader, out io.Writer) error {
	m := New(ctx, svc, versionStr, noColor)
	opts := []tea.ProgramOption{tea.WithAltScreen()}
	if in != nil {
		opts = append(opts, tea.WithInput(in))
	}
	if out != nil {
		opts = append(opts, tea.WithOutput(out))
	}
	p := tea.NewProgram(m, opts...)
	_, err := p.Run()
	return err
}
