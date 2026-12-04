# TUI Design Specification

**Interface:** Interactive Terminal UI  
**Framework:** Bubble Tea  
**Styling:** Lipgloss  
**Status:** Active specification (`v1.5` UX overhaul)

## 1. Design intent

The TUI should feel like a polished developer/security tool, not a web dashboard copied into a terminal. It should be compact, information-dense but readable, keyboard-first, and usable in common terminal emulators.

The TUI is an optional interface over the same application core as CLI commands.

## 2. Visual identity

### Palette

Aligned with the **Denvora Sentinel** obsidian-monochrome brand identity while preserving semantic security colors:

| Role | Hex Color | Usage |
|---|---|---|
| Background | `#0B0D10` | Main obsidian terminal background |
| Surface | `#14181F` | Panels and selected areas |
| Elevated surface | `#1D232D` | Focused panel and modal dialogs |
| Primary text | `#ECEFF4` | Main crisp platinum-white text |
| Muted text | `#949CA8` | Secondary labels and metadata |
| Brand silver | `#C8CDD5` | Header brand mark & dividers |
| Semantic ready / pass | `#65D66E` | Active nav indicator and `READY` / `PASS` states only |
| Critical | `#F05B5B` | Critical severity |
| High | `#F08A4B` | High severity |
| Medium | `#E6C45A` | Medium severity |
| Low | `#63A9E8` | Low severity |
| Border | `#2A313D` | Panel boundaries |

Use color semantically. Do not color every heading green; reserve `#65D66E` for active status/pass cues. Severity colors must always be accompanied by text labels or symbols (`[CRIT]`, `[HIGH]`, `[MED]`, `[LOW]`, `[INFO]`) so meaning is never color-only.

## 3. Layout concept

```text
 ▄▀▀█▄  │  ████▄  █████ ███  ██ ██   ██  ████  █████▄   █████    CLI v1.5.1  ● READY
 █  ◆ █ │  ██  ██ ██▄▄  ████ ██ ██   ██ ██  ██ ██▄▄██▀ ██▄▄▄██   Target:  ./sample-app
 ▀▄▄█▀  │  ████▀  ██▄▄▄ ██ ████  ▀███▀   ████  ██  ██  ██   ██   Scans:   12 | Findings: 24
        │  S  E  N  T  I  N  E  L   ·  Inspect. Understand. Secure.  Mods: [████████] 100%

[● 1 Dashboard] [○ 2 Findings] [○ 3 Scans] [○ 4 Domain] [○ 5 Modules] [○ 6 Reports] [○ 7 Settings]
╭─────────────────────╮ ╭─────────────────────╮ ╭─────────────────────╮
│  SCAN OVERVIEW      │ │  SEVERITY           │ │  MODULES            │
│  Scans:    12       │ │  [CRIT] 1           │ │  secrets     ACTIVE │
│  Findings: 24       │ │  [HIGH] 3           │ │  audit-cfg   ACTIVE │
│  Files:    420      │ │  [MED]  7           │ │  code        ACTIVE │
╰─────────────────────╯ ╰─────────────────────╯ ╰─────────────────────╯
│  RECENT SCANS                                                       │
│  COMMAND GUIDE & SCOPE WARNING (only scan authorized targets)       │
├─────────────────────────────────────────────────────────────────────┤
│  Quick Input > Press d domain/URL | s scan | / search | ? scope     │
│  1-7 Tabs | s Scan | d Domain | / Search | ? Help | q Quit          │
└─────────────────────────────────────────────────────────────────────┘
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

### Empty, error, and confirmation states
- **Empty state:** Clearly explain when no scans exist yet (`Press r to run a scan on the current directory`) or when filters match zero findings (`Press Esc to clear filters`).
- **Error state:** Display concise actionable errors (e.g., unreadable target path) without dumping raw stack traces unless `--verbose` is active.
- **Destructive confirmation modals:** Actions such as clearing scan history (`Clear History`) or overwriting an existing exported report file must open an explicit `[Confirm / Cancel]` modal defaulting focus to **Cancel**.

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
