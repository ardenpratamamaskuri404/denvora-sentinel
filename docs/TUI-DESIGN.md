# TUI Design Specification

**Interface:** Interactive Terminal UI  
**Framework:** Bubble Tea  
**Styling:** Lipgloss  
**Status:** Active specification (`v1.5.3` full-viewport monochrome UX)

## 1. Design intent

The TUI should feel like a polished developer/security tool, not a web dashboard copied into a terminal. It should be compact, information-dense but readable, keyboard-first, and usable in common terminal emulators.

The TUI is an optional interface over the same application core as CLI commands.

## 2. Visual identity

### Palette

Aligned with the **Denvora Sentinel** obsidian-monochrome brand identity while preserving semantic security colors:

| Role | Hex Color | Usage |
|---|---|---|
| Background | `#0B0D10` | Main obsidian terminal background |
| Deep surface | `#0E1117` | Header and footer chrome |
| Surface | `#14181F` | Panels and cards |
| Elevated surface | `#1C222B` | Active tab, selected row, and modal dialogs |
| Platinum | `#F8FAFC` | Logo top metallic highlight and active text |
| Primary text | `#ECEFF4` | Crisp readable body text |
| Brand silver | `#C8CDD5` | Logo mid tone, panel titles, active borders |
| Brushed steel | `#7D8694` | Logo shadow tone and input prompt border |
| Muted text | `#949CA8` | Secondary labels and evidence metadata |
| Semantic ready / pass | `#65D66E` | `READY` dot and `[PASS]` status only |
| Critical | `#F05B5B` | Critical severity `[CRIT]` |
| High | `#F08A4B` | High severity `[HIGH]` |
| Medium | `#E6C45A` | Medium severity `[MED]` |
| Low | `#63A9E8` | Low severity `[LOW]` |
| Border | `#2A313D` | Default panel boundaries |

Use color semantically. Do not color every heading green; reserve `#65D66E` for active status/pass cues. Severity colors must always be accompanied by text labels or symbols (`[CRIT]`, `[HIGH]`, `[MED]`, `[LOW]`, `[INFO]`) so meaning is never color-only.

## 3. Layout concept

```text
 ▄▀▀█▄  │  ████▄  █████ ███  ██ ██   ██  ████  █████▄   █████    CLI v1.5.3  ● READY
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
- Current project/target and workspace mode (`Live Local Core` / `Sample Preview`).
- Total scans, findings, scanned/skipped file counts, and complete severity breakdown (`[CRIT]`, `[HIGH]`, `[MED]`, `[LOW]`, `[INFO]`).
- Active modules status and recent scan history dynamically filling available viewport height.
- Command guide and explicit scope/authorization warning card.

### Findings
- Filter by severity, module, and confidence.
- Search (`/`) by title, rule ID, and path.
- Press `Enter` for explanation, redacted evidence, location, and remediation.
- Never reveal raw secrets.

### Scans
- List recent scans with target, status, duration, and finding count.

### Domain
- Press `d` from any tab to inspect a domain or HTTP/HTTPS URL interactively.
- Shows overall verdict (`SAFE`, `CAUTION`, `RISKY`), risk score, IPs, redirect chain, per-engine breakdown + nested `Details` (`lexical`, `dns`, `rdap`, `tls`, `http`, `tech`, `threatintel`), detected domain findings with `Evidence` + `Fix` remediation, and tech clues (`↑`/`↓`/`PgUp`/`PgDn` scrolling).

### Modules, Reports & Settings
- Browse active modules (`5`), export formats including SARIF & CycloneDX/SPDX (`6`), and scope/safety controls (`7`).

## 5. Navigation and keyboard model

Supported global keys:
- `1`–`7`: jump directly to tabs `Dashboard`..`Settings`.
- `Tab` / `Shift+Tab` / `←` / `→`: switch tabs.
- `↑` / `↓` / `PgUp` / `PgDn` (`j`/`k`): move list selection or scroll Domain breakdown.
- `Enter`: toggle detail view or submit prompt input.
- `/`: search findings.
- `d`: inspect domain/URL safety.
- `s` / `r`: run local workspace scan.
- `?`: open keyboard shortcuts, CLI quick guide, and scope warning overlay.
- `Esc`: close modal/detail or clear active filter.
- `q` / `Ctrl+C`: quit cleanly.

The Quick Input bar and Footer remain docked flush to the bottom edge of the terminal viewport.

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
