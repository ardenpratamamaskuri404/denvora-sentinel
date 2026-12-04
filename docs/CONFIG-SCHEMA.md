# Configuration Schema (`.dvs.yaml` & `.dvsignore`)

**Status:** Baseline contract for Phase 0 / `v0.x`

## 1. Configuration file locations

Denvora Sentinel reads YAML configuration from:
1. Explicit `--config <path>`
2. Project root: `.dvs.yaml` (or `.dvs.yml`)
3. User home config:
   - Linux/macOS: `${XDG_CONFIG_HOME:-~/.config}/dvs/config.yaml`
   - Windows: `%AppData%\dvs\config.yaml`

Unknown keys or invalid types fail fast with **exit code `2`** and an actionable field error.

## 2. `.dvs.yaml` schema

```yaml
version: 1

scan:
  exclude:
    - ".git/**"
    - "node_modules/**"
    - "vendor/**"
    - "dist/**"
    - "build/**"
  max_file_size_bytes: 2097152 # 2 MiB default
  follow_symlinks: false       # Must remain false by default for traversal safety
  offline: false               # Applicable to network-capable modules (e.g., deps in v0.4)

history:
  enabled: true                # Set false to disable local SQLite storage globally
  retention_days: 90           # Auto-prune or manual prune horizon

output:
  format: "text"               # text | json | sarif
  no_color: false
  fail_on: ""                  # "" (disabled) | critical | high | medium | low | info

rules:
  disabled: []                 # List of rule IDs to skip globally, e.g. ["SEC-GENERIC-001"]

allowlist:
  paths:
    - path: "testdata/**"
      reason: "Synthetic test fixtures"
  rules:
    - rule_id: "SEC-JWT-001"
      path: "docs/examples/*.md"
      reason: "Documentation example token"
```

### Field validation rules
- `version`: Must equal `1`.
- `scan.max_file_size_bytes`: Positive integer (`>= 1024`, recommended cap `<= 52428800`).
- `scan.follow_symlinks`: Boolean (`false` by default; even if later enabled, targets outside the canonical root are rejected).
- `history.retention_days`: Non-negative integer (`0` keeps history until manually cleared).
- `output.fail_on`: Empty string or one of `critical`, `high`, `medium`, `low`, `info`.
- `allowlist.*[].reason`: Non-empty string required for auditability (never allow silent suppressions without a reason).

## 3. `.dvsignore` file

Projects may place a `.dvsignore` file at the scan root using `.gitignore`-style glob patterns:

```gitignore
# Ignore generated artifacts and synthetic fixtures
coverage/
*.min.js
testdata/sample-secrets/
```

Default exclusions (`.git/`, `node_modules/`, `vendor/`, common build caches) apply automatically unless explicitly overridden in `.dvs.yaml`.

## 4. Environment variables (`DVS_*`)

| Variable | Equivalent Config / Flag | Example |
|---|---|---|
| `DVS_CONFIG` | `--config` | `./ci/.dvs.yaml` |
| `DVS_NO_COLOR` | `--no-color` (also respects `NO_COLOR`) | `1` |
| `DVS_NO_HISTORY` | `--no-history` | `1` |
| `DVS_OFFLINE` | `--offline` | `1` |
| `DVS_FAIL_ON` | `--fail-on` | `high` |
| `DVS_FORMAT` | `--format` | `json` |

Sentinel never reads or exports arbitrary project environment variables into reports or diagnostics.
