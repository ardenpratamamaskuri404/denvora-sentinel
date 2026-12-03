# TUI Design Specification

**Interface:** Interactive Terminal UI  
**Framework:** Bubble Tea  
**Styling:** Lipgloss  
**Status:** Proposed

## 1. Design intent

The TUI should feel like a polished developer/security tool, not a web dashboard copied into a terminal. It should be compact, information-dense but readable, keyboard-first, and usable in common terminal emulators.

The TUI is an optional interface over the same application core as CLI commands.

## 2. Visual identity

### Palette

| Role | Suggested color | Usage |
|---|---|---|
| Background | `#101210` | Main terminal background |
| Surface | `#191D19` | Panels and selected areas |
| Elevated surface | `#222822` | Focused panel |
| Primary text | `#E7ECE7` | Main text |
| Muted text | `#929C92` | Secondary labels |
| Accent green | `#65D66E` | Active navigation and positive states |
| Critical | `#F05B5B` | Critical severity |
| High | `#F08A4B` | High severity |
| Medium | `#E6C45A` | Medium severity |
| Low | `#63A9E8` | Low severity |
| Border | `#343B34` | Panel boundaries |

Use color semantically. Do not make every heading green. Severity colors must be accompanied by text labels or symbols so meaning is not color-only.

## 3. Layout concept

```text
┌ DENVORA SENTINEL ───────────────────────── v0.x ── ● READY ┐
│  Dashboard   Findings   Scans   Modules   Reports   Settings│
├─────────────────────────────────────────────────────────────┤
│  PROJECT: ./sample-app                 LAST SCAN: 2m ago    │
├──────────────────────┬──────────────────────┬───────────────┤
│  SCAN OVERVIEW       │  SEVERITY            │  MODULES      │
│  Scans       12      │  Critical  1         │  Secrets  ON  │
│  Findings    24      │  High      3         │  Config   ON  │
│  Status   READY      │  Medium    7         │  Deps     OFF │
├──────────────────────┴──────────────────────┴───────────────┤
│  RECENT SCANS                                                │
│  STATUS      TARGET              FINDINGS       WHEN         │
│  COMPLETE    ./sample-app        11             2m ago        │
│  COMPLETE    ./demo-api           4             yesterday     │
├─────────────────────────────────────────────────────────────┤
│  ? Help   Enter Open   / Search   r Run Scan   q Quit         │
└─────────────────────────────────────────────────────────────┘
```

This is a layout guide, not a fixed pixel-perfect requirement. The implementation must adapt to terminal width and height.

## 4. Main views

### Dashboard
- Current project/target.
- Last scan status and time.
- Scan and finding totals.
- Severity summary.
- Enabled module status.
- Recent scans.
- Shortcut to start a scan.

### Findings
- Filter by severity, module, and confidence.
- Search by title, rule ID, and path.
- Open a detail view showing explanation, redacted evidence, location, and remediation.
- Never reveal raw secrets.

### Scans
- List recent scans.
- Show target, status, duration, finding count, and timestamp.
- Open a scan summary.

### Modules
- List available modules and their status.
- Show a short description and supported inputs.
- Clearly distinguish implemented, experimental, and planned modules.

### Reports
- Export a selected scan.
- Choose JSON or HTML when supported.
- Show output path and export status.

### Settings
- Configure exclusions, output path, history, and display preferences.
- Never echo secret values.
- Validate settings before saving.

## 5. Navigation and keyboard model

Suggested global keys:
- `Tab` / `Shift+Tab`: move between major regions.
- `↑` / `↓`: move through lists.
- `←` / `→`: change tabs or filters where applicable.
- `Enter`: open/select.
- `/`: search.
- `?`: help.
- `r`: start scan when available.
- `Esc`: go back/close overlay.
- `q`: quit from top-level view.

Show available shortcuts in a persistent footer. Avoid hidden keyboard-only actions.

## 6. Responsive behavior

- Wide terminals: three-column dashboard panels.
- Medium terminals: two-column layout.
- Narrow terminals: stack panels vertically.
- Very small terminals: show a concise message suggesting a larger terminal or direct CLI command.
- Truncate long paths visually but preserve the full path in detail views.
- Do not rely on Unicode box drawing where terminal support is uncertain; provide a fallback.

## 7. Interaction states

Every long-running operation should show:
- Current operation.
- Progress when measurable.
- Elapsed time.
- Cancellation hint.
- Completed, failed, or cancelled state.

Do not invent percentage progress when the total work is unknown. Use an indeterminate spinner in that case.

## 8. Accessibility and usability

- Maintain readable contrast.
- Do not communicate severity by color alone.
- Support keyboard-only operation.
- Keep labels concise and consistent.
- Avoid excessive animation.
- Respect `NO_COLOR` and `--no-color`.

## 9. Implementation order

1. Define TUI app model and navigation.
2. Build shell/header/footer.
3. Build dashboard with fixture data.
4. Connect dashboard to application services.
5. Build findings list and detail.
6. Add scan progress and cancellation.
7. Add history, modules, reports, and settings.
8. Test at multiple terminal sizes.
