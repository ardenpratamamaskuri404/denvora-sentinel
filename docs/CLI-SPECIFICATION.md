# CLI Specification

**Executable:** `dvs`  
**Status:** Active contract (`v1.0` core + `v1.5` AppSec, SBOM, Threat-Intel, Smart Check & Self-Update)

## 1. Principles

- Commands are predictable and composable.
- Direct commands work without launching the TUI.
- Paths are local unless a future command explicitly documents otherwise.
- Human-readable output is the default; machine-readable output (`json`, `sarif`) is available.
- Destructive actions require explicit confirmation (`--yes` / `--force` or interactive prompt).

## 2. Global usage

```bash
dvs [command] [flags]
```

Running `dvs` without arguments launches the TUI when attached to an interactive terminal. In non-interactive environments (CI, piped output), `dvs` displays concise help and exits `0`.

## 3. Global flags

| Flag | Description |
|---|---|
| `-h, --help` | Show help |
| `-v, --version` | Show version |
| `--config <path>` | Use an explicit Sentinel config file (`.dvs.yaml`) |
| `--no-color` | Disable ANSI colors (also respects `NO_COLOR`) |
| `--verbose` | Show diagnostic details |
| `--quiet` | Minimize non-essential output |

## 4. Commands

### `dvs version`
Print version, commit, build date, and Go version when available.

### `dvs check <path|domain|url>`
Auto-detect whether the target is a local directory, bare hostname, or HTTP/HTTPS URL and invoke the appropriate security pipeline cleanly (`v1.5`).

Proposed flags:
- `--format <text|json|sarif|html>` (default `text`)
- `--output <path>`
- `--exclude <pattern>` (local scans)
- `--fail-on <critical|high|medium|low|info>`
- `--no-history`
- `--offline`
- `--engines <list>` (domain/URL targets)
- `--timeout <duration>`

### `dvs sbom <path>`
Generate a Software Bill of Materials (`CycloneDX 1.5` or `SPDX 2.3` JSON) from detected local manifests (`go.mod`, `package-lock.json`, `requirements.txt`).

Flags:
- `--format <cyclonedx|spdx>` (default `cyclonedx`)
- `--output <path>`

### `dvs update`
Query the official GitHub Releases `latest` endpoint, compare SemVer against the running binary, verify `SHA256SUMS` checksums strictly, and atomically update the installed `dvs` executable (`v1.5`).

Flags:
- `--check` (report availability without modifying files)
- `--format <text|json>`

### `dvs init`
Scaffold a project `.dvs.yaml` configuration file with safe defaults (`v0.7`).

Proposed flags:
- `--force` (overwrite an existing `.dvs.yaml` after confirmation)

### `dvs scan <path>`
Run enabled local scanners against a project directory.

Proposed flags:
- `--format <text|json|sarif>` (default `text`)
- `--output <path>`
- `--exclude <pattern>` (repeatable)
- `--fail-on <critical|high|medium|low|info>` (exit `3` when findings meet or exceed threshold)
- `--no-history`
- `--offline`

Example:

```bash
dvs scan . --format json --output ./sentinel-report.json --fail-on high
```

### `dvs secrets <path>`
Run only the Secret Scanner.

Proposed flags:
- `--format <text|json|sarif>` (default `text`)
- `--output <path>`
- `--exclude <pattern>` (repeatable)
- `--fail-on <critical|high|medium|low|info>`
- `--show-context` (redacted context only)
- `--no-history`

### `dvs deps <path>`
Inspect supported manifests and lockfiles for dependency advisories (`v0.4`). Network access to retrieve advisory data must be explicit and documented.

Proposed flags:
- `--offline`
- `--format <text|json|sarif>`
- `--output <path>`
- `--fail-on <critical|high|medium|low|info>`
- `--no-history`

### `dvs domain <domain>` & `dvs url <url>`
Inspect a domain or URL across multi-engine safety, passive technology fingerprinting, HTTP payload malware/phishing inspection, and keyless Cloudflare Security DoH Threat-Intel (`v0.5` → `v1.5.3`) to assess whether it is safe to open (`SAFE` / `CAUTION` / `RISKY`). Optional `DVS_URLHAUS_AUTH_KEY` enables secondary URLhaus IOC lookups.

Proposed flags:
- `--offline` (run local lexical, IDN homograph, and typosquatting heuristics with zero network access)
- `--engines <list>` (select specific engines: `lexical,dns,rdap,tls,http,tech,threatintel`)
- `--timeout <duration>` (per-engine network timeout, e.g. `10s`)
- `--format <text|json|sarif>`
- `--output <path>`
- `--fail-on <critical|high|medium|low|info>`
- `--no-history`

Example:

```bash
dvs domain example.com --format text
dvs url https://example.com/login --offline
```

### `dvs audit-config <path>`
Inspect supported local application configuration files (`.env`, Docker/Compose, YAML, JSON) and report selected risky settings. *(Renamed from `dvs config` to avoid collision with global `--config <path>`.)*

Proposed flags:
- `--format <text|json|sarif>` (default `text`)
- `--output <path>`
- `--exclude <pattern>` (repeatable)
- `--fail-on <critical|high|medium|low|info>`
- `--no-history`

### `dvs findings`
Browse findings from the most recent scan or a selected scan ID.

Proposed flags:
- `--scan-id <id>`
- `--severity <critical|high|medium|low|info>`
- `--format <text|json>`

### `dvs history`
List saved local scan history.

#### `dvs history clear`
Delete saved local scan history entries (`v0.6` / `v0.7`).

Proposed flags:
- `--before <duration>` (e.g. `30d`, prune older scans only)
- `--yes` (skip interactive confirmation prompt)

### `dvs report`
Export a report from a selected or most recent scan.

Proposed flags:
- `--format <json|html|sarif>`
- `--output <path>`
- `--scan-id <id>`

### `dvs rules`
List enabled detection rules, supported file types, and rule-set version.

Proposed flags:
- `--module <secrets|config|deps|code>`
- `--format <text|json>`

### `dvs settings`
Print the resolved Sentinel configuration path and active non-secret settings. Never print environment secrets or credential values.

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
| 3 | Scan completed with findings at or above `--fail-on` or configured `output.fail_on` threshold |
| 4 | Scan could not complete |
| 5 | Requested path or resource unavailable |

Exit code `3` is opt-in via `--fail-on` or `output.fail_on`. Findings alone do not change exit code `0` unless a policy threshold is configured.

## 7. Configuration discovery and precedence

Sentinel resolves configuration in strict precedence order (highest to lowest):
1. Command-line flags (e.g. `--config`, `--exclude`, `--fail-on`, `--no-history`)
2. Environment variables (`DVS_*`, e.g. `DVS_NO_COLOR=1`, `DVS_NO_HISTORY=1`, `DVS_FAIL_ON=high`)
3. Explicit `--config <path>` file (if provided, fails with exit code `2` if missing or invalid)
4. Project configuration (`./.dvs.yaml` or `./.dvs.yml` inside the scan target or working directory)
5. User configuration (`~/.config/dvs/config.yaml` on Linux/macOS, `%AppData%\dvs\config.yaml` on Windows)
6. Built-in safe defaults

See [Configuration Schema](CONFIG-SCHEMA.md) for the complete `.dvs.yaml` and `.dvsignore` specification.

## 8. Output contract

### JSON (`report.schema_version = "1.0.0"`)

All secret-like evidence must be redacted before serialization. Every JSON report must conform to the following structure:

```json
{
  "schema_version": "1.0.0",
  "tool": {
    "name": "denvora-sentinel",
    "command": "dvs",
    "version": "0.2.0",
    "rule_set_version": "2026.12.0"
  },
  "scan": {
    "id": "scn_01j9x7k3m8w2",
    "target": "/path/to/project",
    "started_at": "2026-12-04T09:00:00Z",
    "finished_at": "2026-12-04T09:00:01Z",
    "duration_ms": 842,
    "status": "completed",
    "modules": ["secrets"],
    "offline": true
  },
  "summary": {
    "files_scanned": 124,
    "files_skipped": 18,
    "total_findings": 1,
    "by_severity": {
      "critical": 0,
      "high": 1,
      "medium": 0,
      "low": 0,
      "info": 0
    }
  },
  "findings": [
    {
      "id": "fnd_8f3a91c04e2b71d5",
      "rule_id": "SEC-AWS-001",
      "module": "secrets",
      "title": "AWS Access Key ID",
      "description": "An AWS IAM access key identifier pattern was detected in a tracked source or configuration file.",
      "severity": "high",
      "confidence": "high",
      "path": "config/dev.env",
      "line": 12,
      "evidence": "AWS_ACCESS_KEY_ID=AKIA****MPLE",
      "remediation": "Revoke and rotate the IAM access key if active, and move credentials to environment injection or a secrets manager.",
      "references": [
        "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html"
      ]
    }
  ],
  "diagnostics": [
    {
      "level": "info",
      "code": "SKIPPED_BINARY",
      "message": "Skipped binary file during text inspection",
      "path": "assets/logo.png",
      "scanner": "secrets",
      "timestamp": "2026-12-04T09:00:00Z"
    }
  ]
}
```

### SARIF 2.1.0 (`v0.7`)

`--format sarif` emits valid OASIS SARIF `2.1.0` for GitHub Code Scanning and CI integrations, mapping `Finding.Severity` to SARIF levels (`error` for `critical`/`high`, `warning` for `medium`, `note` for `low`/`info`) and emitting only redacted `evidence` snippets.

## 9. Compatibility

Avoid changing command meanings or JSON fields in patch releases. Breaking CLI or report-schema changes require a documented migration note and a major `schema_version` bump.
