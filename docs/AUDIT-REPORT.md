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
| **GOV-03** | **GitHub branch protection & private vulnerability reporting:** `main` currently has `protection.enabled: false` on GitHub, and `SECURITY.md` references a private reporting channel in the repository profile. | Unprotected `main` allows accidental direct pushes; reporters need a verified private channel. | Maintainer should enable GitHub Branch Protection (require PR before merging to `main`) and enable **Private vulnerability reporting** in GitHub Settings → Security. |

### B. Brand & visual assets (Resolved on `feat/release-roadmap`)

| ID | Finding | Impact | Resolution |
|---|---|---|---|
| **BRD-01** | Draft banner `assets/logo-contoh-denvorasentinel.png` used a custom `D` glyph that diverged from the official Denvora `D` mark (two-tone white/silver split, diagonal slash, right horizontal notch, internal 4-point star). | Inconsistent brand identity across Denvora tools. | Replaced draft with crisp vector SVGs and high-DPI PNGs (`assets/denvora-sentinel-banner.{svg,png}` at 2172×724 and `assets/denvora-sentinel-icon.{svg,png}` at 1024×1024) preserving the exact Denvora `D` mark with Sentinel orbital perimeter arcs. |
| **BRD-02** | `README.md` lacked the project banner, international quick-start framing, phased release visibility, and accurate license metadata. | Weak first impression for international users and contributors. | Overhauled `README.md` with banner, status badges, phased roadmap summary, CLI overview, governance rules, and Apache-2.0 notice. |

### C. CLI & specification conflicts (Action required before v0.1 / v0.3)

| ID | Finding | Affected Docs | Recommendation |
|---|---|---|---|
| **CLI-01** | **Flag vs subcommand naming collision:** Global flag `--config <path>` specifies Sentinel's own config file, while `dvs config <path>` audits a target project's configuration files. | `CLI-SPECIFICATION.md` | Rename or separate target config auditing to `dvs audit config <path>` or `dvs config-audit <path>` (or keep `dvs config` for Sentinel's own config inspection and `dvs audit config` for scanning) before v0.3 freezes the CLI contract. |
| **CLI-02** | **Missing `--fail-on <severity>` flag:** Exit code `3` requires a configurable failure threshold, but no `--fail-on` flag is listed under `dvs scan` or `dvs secrets`. | `CLI-SPECIFICATION.md` | Add `--fail-on <critical\|high\|medium\|low\|info>` to `dvs scan`, `dvs secrets`, and `dvs deps`. |
| **CLI-03** | **Missing `dvs history clear` command:** `PRD.md` (FR-07) mandates a clear-history operation, while `CLI-SPECIFICATION.md` only documents `dvs history`. | `PRD.md`, `CLI-SPECIFICATION.md` | Document `dvs history clear [--before <duration>]` and `dvs init` (to generate `.dvs.yaml`). |
| **CLI-04** | **Undefined configuration schema & precedence:** Global `--config <path>` is specified, but the default config filename, schema, and environment variable prefix are missing. | `CLI-SPECIFICATION.md`, `SYSTEM-ARCHITECTURE.md` | Standardize `.dvs.yaml` (project) and `~/.config/dvs/config.yaml` (user), `DVS_*` env vars, with precedence: CLI flags > env vars > project config > user config > defaults. |
| **DOC-01** | **Roadmap version gap (`v0.6` → `v0.8`):** `ROADMAP.md` skipped `v0.7`. | `ROADMAP.md` | Added `v0.7 — CI/CD, SARIF, and policy gates` (SARIF 2.1.0, `--fail-on`, `dvs history clear`, `dvs init`). |

### D. Architecture & cross-platform build risks (Action required in Phase 0 / v0.1)

| ID | Finding | Impact | Recommendation |
|---|---|---|---|
| **ARC-01** | **Minimum Go version unset:** `PRD.md` Section 12 leaves minimum Go version open; host uses Go `1.25.6`. | CI and contributor environments can drift. | Pin **Go 1.24+** (or `1.25`) in `go.mod` and GitHub Actions matrix. |
| **ARC-02** | **SQLite CGO cross-compilation risk:** `SYSTEM-ARCHITECTURE.md` selects SQLite without specifying driver; `mattn/go-sqlite3` requires CGO/GCC and complicates Windows/Linux/macOS static builds. | Breaks single-binary cross-platform release builds. | Use pure-Go **`modernc.org/sqlite`** (zero CGO) behind an internal `storage.Store` interface so SQLite can be disabled cleanly (`--no-history`). |
| **ARC-03** | **TUI palette alignment:** `TUI-DESIGN.md` specifies green-tinted neutral surfaces (`#101210` / `#191D19`), whereas Denvora Sentinel's visual identity is monochrome obsidian (`#000000` / `#0D1014`) + platinum-silver (`#E6E9EE`). | Visual disconnect between brand assets and TUI. | Align TUI neutral background/surface tokens to obsidian slate (`#0B0D10` / `#14181F` / `#1D232D`) while keeping `#65D66E` strictly as the semantic `READY / PASS` accent. |

### E. Cybersecurity & detection engineering posture (Action required in v0.2+)

| ID | Finding | Recommendation |
|---|---|---|
| **SEC-01** | **ReDoS safety:** Custom/YAML secret rules could degrade performance if an unsafe regex engine were ever introduced. | Explicitly require Go's stdlib `regexp` (RE2 linear-time guarantee) for all built-in and user-defined patterns; reject backtracking-dependent syntax. |
| **SEC-02** | **Symlink escape & loop protection:** Local directory traversal must prevent directory cycles and escaping outside the canonicalized scan root. | Resolve target root via `filepath.EvalSymlinks`, skip symlinks by default (or enforce root-prefix containment check if follow-symlinks is ever added), and log skipped symlinks as diagnostics. |
| **SEC-03** | **Binary & large-file DoS guards:** Unbounded file reads can spike memory on minified bundles or binaries. | Enforce configurable max file size (default e.g. `2 MiB`), inspect first `8 KiB` for null bytes to skip binaries, and support `.gitignore` + `.dvsignore` + built-in vendor exclusions. |
| **SEC-04** | **Deterministic, secret-free Finding IDs:** `PRD.md` (FR-04) requires stable finding IDs without storing raw secret material. | Compute `Finding.ID` as a truncated SHA-256 over `rule_id + relative_path + line + redacted_fingerprint` (or HMAC/salted hash of position + rule, never raw secret bytes). |
| **SEC-05** | **CI supply-chain & security scanning:** No automated checks exist yet. | Add GitHub Actions in Phase 0 running `gofmt`, `go vet`, `go test -race ./...`, `golangci-lint`, `govulncheck`, and `gosec` on every PR targeting `main`. |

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
