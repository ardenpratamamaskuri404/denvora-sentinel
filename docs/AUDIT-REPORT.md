# Repository & Architecture Audit Report

**Audit date:** 2026-12-03  
**Branch:** `feat/release-roadmap`  
**Scope:** Full audit of repository structure, licensing, Git workflow, brand assets, product specifications, CLI/TUI design, security posture, and release readiness.

---

## 1. Executive summary

Denvora Sentinel is currently at **pre-Phase 0 (documentation & specification baseline)**. All core planning documents (`PRD.md`, `SYSTEM-ARCHITECTURE.md`, `CLI-SPECIFICATION.md`, `TUI-DESIGN.md`, `SECURITY-RULES.md`, `ROADMAP.md`, `DEVELOPMENT-PLAN.md`, `CONTRIBUTING.md`, `SECURITY.md`) are thoughtfully scoped with strong defensive security principles (redaction by design, no raw secret storage, offline-first local scanning, clear separation between CLI/TUI and scanner core).

However, **no Go source code, build tooling, tests, or CI workflows exist yet**, and the audit uncovered several critical repository, licensing, specification, and security-engineering gaps that must be resolved before or during Phase 0.

---

## 2. Findings by category

### A. Licensing & Git governance (Critical — Resolved on `feat/release-roadmap`)

| ID | Finding | Impact | Resolution |
|---|---|---|---|
| **GOV-01** | **License conflict:** Remote `origin/main` (`3b6233b`) contained Apache License 2.0, while local `LICENSE` was MIT and `README.md` still had an MIT placeholder notice. | Legal ambiguity for contributors and distribution. | Standardized on **Apache License 2.0** (`LICENSE` synced with `origin/main`, `README.md` and `CONTRIBUTING.md` updated). |
| **GOV-02** | **No local `.git` or branch protection hygiene:** Workspace lacked `.git`, `.gitignore`, `.gitattributes`, and documented PR/commit rules. | Risk of committing directly to `main`, OS line-ending churn, or accidentally committing binaries/databases. | Initialized Git with `main` untouched at `origin/main`; added `.gitignore` and `.gitattributes`; codified PR-only `main` merges, atomic commits, and English-first standard in `CONTRIBUTING.md` and `docs/DEVELOPMENT-PLAN.md`. |
| **GOV-03** | **GitHub branch protection & security features:** `main` lacked branch protection; private reporting and Dependabot alerts were disabled. | Unprotected `main` allows accidental direct pushes; reporters need a verified private channel. | **Resolved:** Enabled GitHub **Private vulnerability reporting**, **Dependabot alerts**, **Dependabot security updates**, and active **`Protect main (PR-only)`** ruleset (`28718422`); added `.github/dependabot.yml`, `CODE_OF_CONDUCT.md`, `NOTICE`, and PR/issue templates. |

### B. Brand & visual assets (Resolved on `feat/release-roadmap`)

| ID | Finding | Impact | Resolution |
|---|---|---|---|
| **BRD-01** | Draft banner `assets/logo-contoh-denvorasentinel.png` used a custom `D` glyph that diverged from the official Denvora `D` mark (two-tone white/silver split, diagonal slash, right horizontal notch, internal 4-point star). | Inconsistent brand identity across Denvora tools. | Replaced draft with crisp vector SVGs and high-DPI PNGs (`assets/denvora-sentinel-banner.{svg,png}` at 2172×724 and `assets/denvora-sentinel-icon.{svg,png}` at 1024×1024) preserving the exact Denvora `D` mark with Sentinel orbital perimeter arcs. |
| **BRD-02** | `README.md` lacked the project banner, international quick-start framing, phased release visibility, and accurate license metadata. | Weak first impression for international users and contributors. | Overhauled `README.md` with banner, status badges, phased roadmap summary, CLI overview, governance rules, and Apache-2.0 notice. |

### C. CLI & specification conflicts (Resolved in specs on `feat/release-roadmap`)

| ID | Finding | Affected Docs | Resolution |
|---|---|---|---|
| **CLI-01** | **Flag vs subcommand naming collision:** Global `--config <path>` vs `dvs config <path>`. | `CLI-SPECIFICATION.md` | Renamed config-audit command to `dvs audit-config <path>`. |
| **CLI-02** | **Missing `--fail-on <severity>` flag:** Exit code `3` lacked a documented CLI flag. | `CLI-SPECIFICATION.md` | Added `--fail-on <critical\|high\|medium\|low\|info>` across scan commands. |
| **CLI-03** | **Missing `dvs history clear` and `dvs init`:** Required by `PRD.md` FR-07 and `ROADMAP.md` v0.7. | `PRD.md`, `CLI-SPECIFICATION.md` | Documented `dvs history clear [--before] [--yes]` and `dvs init [--force]`. |
| **CLI-04** | **Undefined configuration schema & precedence:** Default config file and `DVS_*` env vars were unspecified. | `CLI-SPECIFICATION.md`, `CONFIG-SCHEMA.md` | Created `docs/CONFIG-SCHEMA.md` and documented precedence in `CLI-SPECIFICATION.md`. |
| **DOC-01** | **Roadmap version gap (`v0.6` → `v0.8`):** `ROADMAP.md` skipped `v0.7`. | `ROADMAP.md` | Added `v0.7 — CI/CD, SARIF, and policy gates`. |

### D. Architecture & cross-platform build risks (Resolved in specs on `feat/release-roadmap`)

| ID | Finding | Impact | Resolution |
|---|---|---|---|
| **ARC-01** | **Minimum Go version unset:** `PRD.md` Section 12 left Go version open. | CI and contributor environments could drift. | Locked **Go 1.24+** in `PRD.md` and `SYSTEM-ARCHITECTURE.md`. |
| **ARC-02** | **SQLite CGO cross-compilation risk:** `mattn/go-sqlite3` breaks pure cross-platform builds. | Breaks single-binary release distribution. | Locked pure-Go **`modernc.org/sqlite`** in `PRD.md` and `SYSTEM-ARCHITECTURE.md`. |
| **ARC-03** | **TUI palette alignment:** Green-tinted surfaces vs obsidian brand identity. | Visual disconnect between brand assets and TUI. | Aligned `TUI-DESIGN.md` neutral tokens to obsidian (`#0B0D10` / `#14181F` / `#1D232D`) while keeping `#65D66E` strictly semantic. |

### E. Cybersecurity & detection engineering posture (Specified; enforced in code in Phase 0 / v0.2)

| ID | Finding | Status & Action |
|---|---|---|
| **SEC-01** | **ReDoS safety:** Regex rules must avoid catastrophic backtracking. | **Specified** in `SYSTEM-ARCHITECTURE.md` & `SECURITY-RULES.md`: require Go stdlib `RE2` (`regexp`). |
| **SEC-02** | **Symlink escape & loop protection:** Traversal must stay inside canonical scan root. | **Specified** in `SYSTEM-ARCHITECTURE.md` & `SECURITY-RULES.md`: `filepath.EvalSymlinks`, skip symlinks by default (`SKIPPED_SYMLINK`). |
| **SEC-03** | **Binary & large-file DoS guards:** Prevent unbounded memory reads. | **Specified** in `SYSTEM-ARCHITECTURE.md` & `CONFIG-SCHEMA.md`: `2 MiB` default cap, `8 KiB` null-byte binary check. |
| **SEC-04** | **Deterministic, secret-free Finding IDs:** Stable IDs without raw secrets. | **Specified** in `SYSTEM-ARCHITECTURE.md`: truncated SHA-256 of rule/path/line/redacted fingerprint, plus redaction spec in `SECURITY-RULES.md`. |
| **SEC-05** | **CI supply-chain & security scanning:** Automated Go CI & security workflows. | **Resolved in Phase 0:** Added `.github/workflows/ci.yml` (`go test`, `gofmt`, `go vet`, `golangci-lint` + `gosec`, `govulncheck`, cross-platform builds), `.github/workflows/codeql.yml`, and `gomod` Dependabot monitoring. |

---

## 3. Phased release execution plan

| Phase | Target Branch / PR Focus | Key Deliverables | Exit Gate |
|---|---|---|---|
| **Phase 0** *(Current)* | `feat/release-roadmap` → **Phase 0 PR** | Brand assets, Apache-2.0 alignment, audit report, `.gitignore`/`.gitattributes`, `go.mod`, `cmd/dvs`, `dvs version`, `dvs --help`, `.dvs.yaml` loader, GitHub Actions CI (`test`, `vet`, `govulncheck`). | `dvs version` & `dvs --help` build cleanly on Windows/Linux/macOS and CI passes. |
| **v0.1** | `feat/cli-tui-shell` | Cobra command tree, shared `internal/app` service interfaces, Bubble Tea TUI shell (Dashboard, responsive layout, `NO_COLOR`, keyboard help). | TUI and CLI launch cleanly across terminal sizes with zero fabricated findings. |
| **v0.2** | `feat/secret-scanner` | Safe local walker, binary/size/symlink guards, RE2 secret rule engine, strict redaction pipeline, JSON schema v1 output, positive/negative/false-positive fixtures. | Zero raw secret leakage in stdout, JSON, or logs; all fixture suites pass. |
| **v0.3** | `feat/config-auditor` | `.env`, Docker/Compose, YAML/JSON risky setting checks with clear remediation and fixture tests. | Every rule documented with known limitations and tests. |
| **v0.4** | `feat/dependency-auditor` | `go.mod`, `package-lock.json`, `requirements.txt` parsing; explicit `--offline` vs OSV advisory lookup with freshness metadata. | Explicit distinction between vulnerable, clean, and unknown/offline. |
| **v0.5** | `feat/code-analyzer` | Scoped heuristic code checks with confidence labels and false-positive fixtures. | Clear heuristic labeling; zero exploitability overclaims. |
| **v0.6** | `feat/history-and-html` | Pure-Go SQLite (`modernc.org/sqlite`) sanitized scan history, local HTML report export, TUI detail/history/reports views. | Sanitized storage verified; offline HTML reports accessible and self-contained. |
| **v0.7** | `feat/ci-sarif-policy` | SARIF 2.1.0 output, `--fail-on <severity>` exit code `3`, `dvs history clear`, `dvs init`. | Deterministic CI integration validated in GitHub Actions. |
| **v0.8** | `release/v0.8-rc` | Large-repo benchmarks, multi-size TUI tests, GoReleaser cross-platform binaries, threat model & license audit. | Release Candidate passes full verification checklist. |
| **v1.0** | `release/v1.0` | Frozen CLI & JSON/SARIF contracts, signed checksums/binaries, `CHANGELOG.md`, public release notes. | Production-ready v1.0 release on GitHub Releases. |
