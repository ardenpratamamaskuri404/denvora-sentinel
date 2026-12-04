// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/tui/styles"
)

const htmlReportTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; script-src 'none';">
<title>Denvora Sentinel Security Report — {{.ScanID}}</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #0c1017;
    --panel: #131a24;
    --border: #263142;
    --text: #e6edf3;
    --muted: #93a1b5;
    --accent: #38bdf8;
    --crit: #f87171;
    --high: #fb923c;
    --med: #facc15;
    --low: #60a5fa;
    --ok: #34d399;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 2rem;
    background: var(--bg);
    color: var(--text);
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    line-height: 1.5;
  }
  main { max-width: 1120px; margin: 0 auto; }
  header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 1rem;
    padding: 1.25rem 1.5rem;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    margin-bottom: 1.5rem;
  }
  h1 { margin: 0 0 .25rem; font-size: 1.4rem; color: var(--accent); }
  h2 { margin: 1.75rem 0 .75rem; font-size: 1.1rem; border-bottom: 1px solid var(--border); padding-bottom: .35rem; }
  .meta { color: var(--muted); font-size: .92rem; }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: .85rem;
    margin-bottom: 1.5rem;
  }
  .card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: .9rem 1rem;
  }
  .card .label { color: var(--muted); font-size: .8rem; text-transform: uppercase; letter-spacing: .04em; }
  .card .val { font-size: 1.5rem; font-weight: 700; margin-top: .2rem; }
  .sev { display: inline-block; padding: .15rem .5rem; border-radius: 4px; font-size: .78rem; font-weight: 700; text-transform: uppercase; }
  .sev-critical { background: rgba(248,113,113,.16); color: var(--crit); }
  .sev-high { background: rgba(251,146,60,.16); color: var(--high); }
  .sev-medium { background: rgba(250,204,21,.16); color: var(--med); }
  .sev-low, .sev-info { background: rgba(96,165,250,.16); color: var(--low); }
  .verdict-SAFE { color: var(--ok); font-weight: 700; }
  .verdict-CAUTION { color: var(--med); font-weight: 700; }
  .verdict-RISKY { color: var(--crit); font-weight: 700; }
  table {
    width: 100%;
    border-collapse: collapse;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
    font-size: .92rem;
  }
  th, td {
    padding: .7rem .85rem;
    text-align: left;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }
  th { background: #18212e; color: var(--muted); font-weight: 600; font-size: .82rem; text-transform: uppercase; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .86rem; word-break: break-word; }
  footer { margin-top: 2rem; color: var(--muted); font-size: .85rem; }
</style>
</head>
<body>
<main>
  <header>
    <div>
      <h1>Denvora Sentinel — Security Inspection Report</h1>
      <div class="meta">Scan ID: <code>{{.ScanID}}</code> &bull; Target: <code>{{.Target}}</code></div>
      <div class="meta">Modules: <code>{{.Modules}}</code> &bull; Rule Set: <code>{{.RuleSet}}</code> &bull; Offline: <code>{{.Offline}}</code></div>
    </div>
    <div class="meta">
      <div>Tool: <code>{{.ToolVersion}}</code></div>
      <div>Schema: <code>{{.SchemaVersion}}</code></div>
      <div>Duration: <code>{{.DurationMs}} ms</code></div>
    </div>
  </header>

  <section aria-label="Summary metrics" class="grid">
    <div class="card"><div class="label">Files Scanned</div><div class="val">{{.FilesScanned}}</div></div>
    <div class="card"><div class="label">Total Findings</div><div class="val">{{.TotalFindings}}</div></div>
    <div class="card"><div class="label">Critical</div><div class="val" style="color:var(--crit)">{{.Critical}}</div></div>
    <div class="card"><div class="label">High</div><div class="val" style="color:var(--high)">{{.High}}</div></div>
    <div class="card"><div class="label">Medium</div><div class="val" style="color:var(--med)">{{.Medium}}</div></div>
    <div class="card"><div class="label">Low / Info</div><div class="val" style="color:var(--low)">{{.LowInfo}}</div></div>
  </section>

  {{if .HasDomain}}
  <section aria-label="Domain safety assessment">
    <h2>Domain &amp; URL Safety Assessment</h2>
    <p>Verdict: <span class="verdict-{{.DomainVerdict}}">{{.DomainVerdict}}</span> (Risk Score: {{.DomainRiskScore}}/100)</p>
    {{if .DomainEngines}}
    <table>
      <thead><tr><th>Engine</th><th>Status</th><th>Summary</th></tr></thead>
      <tbody>
        {{range .DomainEngines}}
        <tr><td><code>{{.Name}}</code></td><td><code>{{.Status}}</code></td><td>{{.Summary}}</td></tr>
        {{end}}
      </tbody>
    </table>
    {{end}}
    {{if .DomainTech}}
    <h3>Detected Infrastructure &amp; Tech Clues</h3>
    <table>
      <thead><tr><th>Technology</th><th>Category</th><th>Evidence</th></tr></thead>
      <tbody>
        {{range .DomainTech}}
        <tr><td><strong>{{.Name}}</strong></td><td>{{.Category}}</td><td><code>{{.Evidence}}</code></td></tr>
        {{end}}
      </tbody>
    </table>
    {{end}}
  </section>
  {{end}}

  <section aria-label="Security findings">
    <h2>Findings ({{.TotalFindings}})</h2>
    {{if .Findings}}
    <table>
      <thead>
        <tr>
          <th>Severity</th>
          <th>Rule / Module</th>
          <th>Title &amp; Remediation</th>
          <th>Location &amp; Redacted Evidence</th>
        </tr>
      </thead>
      <tbody>
        {{range .Findings}}
        <tr>
          <td><span class="sev sev-{{.Severity}}">{{.Severity}}</span><br><small>conf: {{.Confidence}}</small></td>
          <td><code>{{.RuleID}}</code><br><small>{{.Module}}</small></td>
          <td><strong>{{.Title}}</strong><br><small>{{.Remediation}}</small></td>
          <td><code>{{.Path}}:{{.Line}}</code><br><code>{{.Evidence}}</code></td>
        </tr>
        {{end}}
      </tbody>
    </table>
    {{else}}
    <p>No findings detected by active rules.</p>
    {{end}}
  </section>

  {{if .Diagnostics}}
  <section aria-label="Diagnostics">
    <h2>Diagnostics</h2>
    <ul>
      {{range .Diagnostics}}
      <li><code>[{{.Level}}] {{.Code}}</code> ({{.Path}}): {{.Message}}</li>
      {{end}}
    </ul>
  </section>
  {{end}}

  <footer>
    Generated locally by Denvora Sentinel (offline, self-contained HTML; all secret values redacted prior to export).
  </footer>
</main>
</body>
</html>
`

type htmlViewModel struct {
	ScanID          string
	Target          string
	Modules         string
	RuleSet         string
	Offline         bool
	ToolVersion     string
	SchemaVersion   string
	DurationMs      int64
	FilesScanned    int
	TotalFindings   int
	Critical        int
	High            int
	Medium          int
	LowInfo         int
	HasDomain       bool
	DomainVerdict   string
	DomainRiskScore int
	DomainEngines   []findings.DomainEngineSummary
	DomainTech      []findings.TechFingerprint
	Findings        []findings.Finding
	Diagnostics     []findings.Diagnostic
}

// MarshalHTML renders rep as a self-contained, offline-safe HTML5 report with
// strict HTML escaping and zero external resource dependencies.
func MarshalHTML(rep findings.Report) ([]byte, error) {
	tmpl, err := template.New("sentinel_report").Parse(htmlReportTemplate)
	if err != nil {
		return nil, fmt.Errorf("parse html report template: %w", err)
	}

	sanitizedFindings := make([]findings.Finding, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		f.Title = styles.SanitizeText(f.Title)
		f.Description = styles.SanitizeText(f.Description)
		f.Path = styles.SanitizeText(f.Path)
		f.Evidence = styles.SanitizeText(f.Evidence)
		f.Remediation = styles.SanitizeText(f.Remediation)
		sanitizedFindings = append(sanitizedFindings, f)
	}

	sanitizedDiags := make([]findings.Diagnostic, 0, len(rep.Diagnostics))
	for _, d := range rep.Diagnostics {
		d.Path = styles.SanitizeText(d.Path)
		d.Message = styles.SanitizeText(d.Message)
		sanitizedDiags = append(sanitizedDiags, d)
	}

	vm := htmlViewModel{
		ScanID:        styles.SanitizeText(rep.Scan.ID),
		Target:        styles.SanitizeText(rep.Scan.Target),
		Modules:       strings.Join(rep.Scan.Modules, ", "),
		RuleSet:       styles.SanitizeText(rep.Tool.RuleSetVersion),
		Offline:       rep.Scan.Offline,
		ToolVersion:   styles.SanitizeText(rep.Tool.Version),
		SchemaVersion: styles.SanitizeText(rep.SchemaVersion),
		DurationMs:    rep.Scan.DurationMs,
		FilesScanned:  rep.Summary.FilesScanned,
		TotalFindings: rep.Summary.TotalFindings,
		Critical:      rep.Summary.BySeverity.Critical,
		High:          rep.Summary.BySeverity.High,
		Medium:        rep.Summary.BySeverity.Medium,
		LowInfo:       rep.Summary.BySeverity.Low + rep.Summary.BySeverity.Info,
		Findings:      sanitizedFindings,
		Diagnostics:   sanitizedDiags,
	}

	if rep.DomainAssessment != nil {
		vm.HasDomain = true
		vm.DomainVerdict = styles.SanitizeText(rep.DomainAssessment.Verdict)
		vm.DomainRiskScore = rep.DomainAssessment.RiskScore
		vm.DomainEngines = rep.DomainAssessment.Engines
		vm.DomainTech = rep.DomainAssessment.TechStack
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, vm); err != nil {
		return nil, fmt.Errorf("render html report: %w", err)
	}
	return buf.Bytes(), nil
}
