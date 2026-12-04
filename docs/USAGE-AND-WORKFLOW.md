# Usage Guide & System Workflow

**Product:** Denvora Sentinel (`dvs`)  
**Status:** Architectural & operational guide (`Phase 0` → `v1.0`)

---

## 1. Purpose & Why Denvora Sentinel Exists

Modern software projects routinely accumulate hidden application-security risks:
- Accidental secrets or API tokens committed in `.env`, configuration files, scripts, or test fixtures.
- Risky default settings in Dockerfiles, Compose stacks, YAML/JSON configs, or local dev manifests.
- Outdated third-party packages with known security advisories.
- Heuristic code anti-patterns that deserve manual security review.

Many existing security scanners are either fragmented across separate tools, noisy with unexplainable alerts, dependent on cloud dashboards, or difficult for developers and cybersecurity learners to interpret.

**Denvora Sentinel solves this** by unifying local defensive security inspection into a single, fast, cross-platform Go binary (`dvs`) that works both as a **scriptable CLI** and an **interactive Terminal UI (TUI)**—without uploading source code or storing raw secrets.

---

## 2. Primary Use Cases

| Audience | How They Use `dvs` |
|---|---|
| **Developers** | Run quick local checks (`dvs scan .` / `dvs secrets .`) before committing or opening a Pull Request. |
| **Cybersecurity Learners & Students** | Inspect sample projects in the interactive TUI (`dvs`) to understand *what* was flagged, *why* it matters, its *severity vs confidence*, and *how to remediate it*. |
| **Small Teams & Maintainers** | Enforce policy gates in CI/CD (`dvs scan . --format sarif --fail-on high`) without maintaining complex server infrastructure. |
| **System Administrators** | Audit local service configurations (`dvs audit-config <path>`) and generate self-contained HTML or JSON reports (`dvs report`). |

---

## 3. How to Use `dvs` (Intended Workflows)

> **Note:** Features activate progressively by release milestone (`Phase 0` → `v1.0`). Check [ROADMAP.md](ROADMAP.md) for current release availability.

### A. Interactive TUI Mode (Human Exploration)

Launch the terminal dashboard inside any project directory:

```bash
dvs
```

1. **Dashboard** shows target path, last scan timestamp, total findings by severity, and module readiness.
2. Press `r` to start a local scan or `d` to jump to the **Domain** tab and inspect a domain/URL verdict.
3. Switch to **Findings** (`Tab` / arrow keys) to filter by severity/module/confidence, search with `/`, and press `Enter` to inspect redacted evidence and remediation steps.
4. Open **Reports** (`dvs report`) or **Domain** (`Tab`), and manage saved scans cleanly with `dvs history` / `dvs history clear --yes`.

### B. Direct CLI Mode (Fast Checks & Scripting)

```bash
# 1. Verify binary & rule-set version (Phase 0)
dvs version

# 2. Initialize a project .dvs.yaml config with safe defaults (v0.7)
dvs init

# 3. Run Secret Scanner only with redacted line context (v0.2)
dvs secrets . --show-context

# 4. Run full enabled local scan and export JSON report (v0.2+)
dvs scan . --format json --output ./sentinel-report.json

# 5. Audit risky application configuration files (v0.3)
dvs audit-config ./deploy --format text

# 6. Check dependencies offline or with explicit advisory lookup (v0.4)
dvs deps . --offline

# 7. Assess whether a domain or URL is safe to open + inspect tech engines (v0.5)
dvs domain example.com
dvs url https://example.com/login --offline

# 8. CI/CD policy gate with SARIF upload (v0.7)
dvs scan . --format sarif --output ./sentinel.sarif --fail-on high --no-history

# 9. Clear local scan history (requires explicit --yes)
dvs history clear --before 30d --yes
```

---

## 4. How the System Works (End-to-End Architecture Flow)

Every CLI subcommand and TUI action invokes the **same core application pipeline** inside `internal/app`:

```text
  [CLI (Cobra)]       [TUI (Bubble Tea)]
        \                   /
         v                 v
     +-------------------------+
     |   1. Input & Config     |  Flags > DVS_* env > .dvs.yaml > user config > defaults
     +-------------------------+
                  |
                  v
     +-------------------------+
     |   2. Target Validator   |  Canonicalize path (EvalSymlinks), verify readable dir
     +-------------------------+
                  |
                  v
     +-------------------------+
     |   3. Safe File Walker   |  Apply default/.dvsignore exclusions, skip symlinks,
     |                         |  skip >2 MiB files & binary files (8 KiB null check)
     +-------------------------+
                  |
                  v
     +-------------------------+
     |   4. Scanner Registry   |  secrets (RE2) | audit-config | deps | code-analyzer
     +-------------------------+
                  |
                  v
     +-------------------------+
     |   5. Redactor & Model   |  Mask raw secrets, compute deterministic Finding.ID,
     |      Normalizer         |  attach severity/confidence/remediation & diagnostics
     +-------------------------+
            /           \
           v             v
  +----------------+   +------------------------------+
  | 6a. Pure-Go    |   | 6b. Reporters & Presenters   |
  | SQLite History |   | Text / TUI / JSON / HTML /   |
  | (Sanitized)    |   | SARIF 2.1.0 + Exit Code      |
  +----------------+   +------------------------------+
```

### Step-by-step Guarantees
1. **Strict Separation of Concerns:** Scanners never print to stdout/stderr, never mutate project files, and never read outside the validated scan root.
2. **Pre-Persistence Redaction:** Matched secrets are masked (`[REDACTED]` or `4****4`) *before* `Finding` structs are returned—so raw credentials never reach SQLite, terminal output, logs, or exported reports.
3. **Deterministic Results:** `Finding.ID` is computed from `rule_id + relative_path + line + redacted_fingerprint`, enabling consistent tracking across repeated scans and CI runs.
4. **Honest Diagnostics:** Skipped binary files, oversized files, symlinks, or unreadable permissions are surfaced transparently in `diagnostics` rather than silently ignored.

---

## 5. Safe-Use Boundary & Non-Goals

Denvora Sentinel is strictly a **defensive local inspection toolkit**. It intentionally will **never**:
- Exploit vulnerabilities, validate/log in with discovered credentials, or attack remote hosts.
- Upload your source code or project files to third-party servers.
- Silently rewrite source files or rotate credentials on your behalf.
- Claim that a zero-finding scan guarantees absolute security.

---

## 6. Supported Environments & Known Limitations

### Supported Environments (`v0.8` Release Candidate)
- **Operating Systems & Architectures:** Linux (`amd64`, `arm64`), Windows (`amd64`), and macOS (`amd64`, `arm64`) with zero CGO dependencies (`CGO_ENABLED=0`).
- **Build Toolchain:** Go `1.26+` (`go.mod` `1.26.0`, pure-Go SQLite via `modernc.org/sqlite`).
- **Optional External Runtime:** `git` executable in `PATH` is required only for `dvs git-history`. All other scanners, TUI, SQLite history, and HTML/SARIF exports work standalone offline.

### Known Limitations
- **Pattern-Based Code Analysis (`dvs code`):** Evaluates scoped RE2 AST-free heuristics for Go, JS/TS, and Python; `[Heuristic]` findings require manual data-flow verification to confirm exploitability.
- **Advisory Coverage (`dvs deps`):** `--offline` relies on Sentinel's bundled `rules/advisories.yaml` snapshot (`ADVISORY_DATA_UNAVAILABLE` warning shown); full ecosystem lookups require network access to `api.osv.dev`.
- **Domain & URL Safety (`dvs domain` / `dvs url`):** `--offline` runs lexical/homograph/typosquatting heuristics only; live DNS, RDAP, TLS, and HTTP passive probes require outbound internet access and strictly block private/loopback/link-local IPs (`TM-09`).
- **Archive & Binary Contents:** Binary executables, symlinks, and files exceeding `scan.max_file_size_bytes` (`2 MiB` default) are skipped with explicit diagnostics rather than decompressed or parsed.
