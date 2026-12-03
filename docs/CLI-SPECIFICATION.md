# CLI Specification

**Executable:** `dvs`  
**Status:** Proposed interface for v0.x

## 1. Principles

- Commands are predictable and composable.
- Direct commands work without launching the TUI.
- Paths are local unless a future command explicitly documents otherwise.
- Human-readable output is the default; machine-readable output is available.
- Destructive actions require explicit confirmation.

## 2. Global usage

```bash
dvs [command] [flags]
```

Running `dvs` without arguments launches the TUI when attached to a compatible terminal. In non-interactive environments, display help.

## 3. Global flags

| Flag | Description |
|---|---|
| `-h, --help` | Show help |
| `-v, --version` | Show version |
| `--config <path>` | Use explicit config file |
| `--no-color` | Disable ANSI colors |
| `--verbose` | Show diagnostic details |
| `--quiet` | Minimize non-essential output |

## 4. Commands

### `dvs version`
Print version, commit, build date, and Go version when available.

### `dvs scan <path>`
Run enabled local scanners against a project directory.

Proposed flags:
- `--format <text|json>`
- `--output <path>`
- `--exclude <pattern>` (repeatable)
- `--no-history`
- `--offline`

Example:

```bash
dvs scan . --format json --output ./sentinel-report.json
```

### `dvs secrets <path>`
Run only the Secret Scanner.

Proposed flags:
- `--format <text|json>`
- `--output <path>`
- `--exclude <pattern>`
- `--show-context` (redacted context only)

### `dvs deps <path>`
Inspect supported manifests and lockfiles for dependency advisories. Network access to retrieve advisory data must be explicit and documented.

Proposed flags:
- `--offline`
- `--format <text|json>`
- `--output <path>`

### `dvs config <path>`
Inspect supported local application configuration files and report selected risky settings.

### `dvs findings`
Browse findings from the most recent scan or a selected scan ID.

### `dvs history`
List saved scan history.

### `dvs report`
Export a report from a selected or most recent scan.

Proposed flags:
- `--format <json|html>`
- `--output <path>`
- `--scan-id <id>`

### `dvs rules`
List enabled detection rules and rule-set version.

### `dvs settings`
Print the active configuration path and selected settings. Avoid printing secret values.

## 5. TUI navigation

Launching `dvs` opens:
- Dashboard
- Findings
- Scans
- Modules
- Reports
- Settings

## 6. Exit codes

| Code | Meaning |
|---:|---|
| 0 | Command completed; no policy-defined failure |
| 1 | General application error |
| 2 | Invalid arguments or configuration |
| 3 | Scan completed with findings at or above configured failure threshold |
| 4 | Scan could not complete |
| 5 | Requested path or resource unavailable |

Exit code 3 is optional and should only be enabled through documented policy or a flag. Findings are not automatically equivalent to command failure.

## 7. Output contract

JSON output must include:
- `schema_version`
- `tool`
- `scan`
- `summary`
- `findings`
- `diagnostics`

All secret-like evidence must be redacted. The JSON schema must be versioned and documented before public release.

## 8. Compatibility

Avoid changing command meanings or JSON fields in patch releases. Breaking CLI or report-schema changes require a documented migration note and appropriate versioning.
