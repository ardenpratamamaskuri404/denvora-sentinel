# Changelog

All notable changes to **Denvora Sentinel** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

- Future `v2.0`–`v3.0` cybersecurity suite expansions (IaC/CSPM, host hardening/YARA, plugin SDK — see [docs/ROADMAP.md](docs/ROADMAP.md)).

## [1.5.3] - 2026-12-04

### Added & Fixed
- **Keyless Threat-Intel DNS + Passive Payload Inspection ([internal/scanner/domain](internal/scanner/domain)):**
  - Switched default passive Threat-Intel engine to keyless **Cloudflare Security DoH (`1.1.1.2`)** malware/phishing DNS filtering (retaining optional `DVS_URLHAUS_AUTH_KEY` / `URLhaus` feed support cleanly without `HTTP 401` errors).
  - Added passive HTTP payload & script risk checks (`DOM-HTTP-EXECUTABLE-PAYLOAD` for `.exe`/dropper binaries, `DOM-HTTP-HIDDEN-IFRAME` external hidden iframes, `DOM-HTTP-CREDENTIAL-EXFIL` cross-origin password forms, `DOM-HTTP-OBFUSCATED-LOADER`, and `DOM-HTTP-CRYPTOMINER`) plus explicit present/missing header lists.
  - Added `www.` subdomain fallback to parent domain (`apex`) for DNS `NS`/`MX`/`SPF`/`DMARC` records so legitimate subdomains inherit apex email-posture checks accurately.
- **Full-Screen Viewport-Docked TUI & Complete Domain Breakdown ([internal/tui/model](internal/tui/model)):**
  - Expanded TUI body panels to stretch seamlessly across the full terminal height (`Quick Input` + `Footer` anchored cleanly to the bottom row with zero black dead space across `140x44`, `120x36`, `84x24`, and `56x18`).
  - Fixed Dashboard `SEVERITY` counter to include `[INFO]` so breakdown totals match `Findings` 100%.
  - Upgraded Tab `4 Domain` (`renderDomain`) to show full per-engine `Details`, detected domain security findings (`Evidence` + word-wrapped `Remediation`), redirect chains, infrastructure clues, and smooth keyboard scrolling (`Up`/`Down`/`PgUp`/`PgDn`).

## [1.5.2] - 2026-12-04

### Security
- **Cryptographic SLSA Provenance & Reproducible Releases ([.github/workflows/release.yml](.github/workflows/release.yml)):** Added Sigstore/OIDC `actions/attest-build-provenance` signing for all release archives, attached CycloneDX/SPDX SBOMs, and multi-arch `ghcr.io` container digests (`gh attestation verify` compatible). Switched release packaging to deterministic builds (`SOURCE_DATE_EPOCH`, `-trimpath -buildvcs=false`, normalized `tar`/`zip` mtimes) and enforced source-on-`main` ancestry checks (`git merge-base --is-ancestor`).
- **CI Workflow, Docker & Tag Ruleset Hardening:** Pinned all GitHub Actions in `ci.yml`, `codeql.yml`, and `release.yml` to immutable 40-char commit SHAs (`persist-credentials: false`), pinned `Dockerfile` base images to exact SHA-256 digests (`golang:1.26-alpine`, `alpine:3.21`), restricted `release.yml` triggers strictly to `push: tags: ["v*.*.*"]`, and enabled repository tag protection ruleset on `refs/tags/v*`.
- **Self-Updater Origin Locking ([internal/updater](internal/updater)):** Enforced `https://` scheme and official GitHub release host allowlist (including redirect verification) prior to downloading checksums or binaries.
- **Documentation & Threat Model (`TM-10`):** Updated [SECURITY.md](SECURITY.md), [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md), [docs/RELEASE-PROCESS.md](docs/RELEASE-PROCESS.md), and [README.md](README.md) with binary/container provenance verification instructions and zero-trust source-build / sandboxed Docker commands.

## [1.5.1] - 2026-12-04

### Fixed
- **TUI Monochrome Branding & Responsive Viewport Layout ([internal/tui](internal/tui)):** Aligned all TUI header artwork, tab highlights, selection rows, and input prompt borders to Denvora Sentinel's obsidian-platinum/metallic-silver identity (removing orange/gold accents) with the `D` shield emblem, `DENVORA SENTINEL` wordmark, and crisp `Inspect. Understand. Secure.` slogan. Fixed column border widths so all Dashboard panels align flush edge-to-edge and added height-aware adaptive rendering so smaller terminal windows (`84x24`, `56x18`) remain readable without vertical clipping.

## [1.5.0] - 2026-12-04

### Added
- **Go AST SAST Engine (`internal/scanner/astgo`):** Structural Go standard-library `go/parser` + `go/ast` analyzer wired into `dvs code`, `dvs scan`, and `dvs check`, detecting intra-procedural untrusted HTTP request inputs reaching `exec.Command`, raw SQL queries, and file operations (`AST-GO-001`), AST `tls.Config{InsecureSkipVerify: true}` (`AST-GO-002`), and unbounded `http.Server` / `http.ListenAndServe` listeners without `ReadHeaderTimeout` (`AST-GO-003`), while honoring inline `// dvs:ignore` directives and `_test.go` confidence downgrades.
- **SBOM Exporter (`internal/sbom` & `dvs sbom <path>`):** Generates standard **CycloneDX 1.5 JSON** and **SPDX 2.3 JSON** bills of materials (`--format cyclonedx|spdx --output <path>`) with valid `pkg:` PURLs from `go.mod`, `package-lock.json`, and `requirements.txt`.
- **Threat-Intel IOC Engine (`internal/scanner/domain/threatintel.go`):** Added passive Threat-Intel host lookup (`EngineThreatIntel` / `threatintel`) across `dvs domain`, `dvs url`, and `dvs check`, surfacing `DOM-INTEL-001` findings with graceful `--offline` skip and unreachable fallback.
- **Smart Check & Verified Self-Updater (`dvs check`, `dvs update`):** Added `dvs check <path|domain|url>` auto-detection plus `internal/updater` & `dvs update [--check]` querying GitHub Releases `latest`, verifying official `SHA256SUMS` digests strictly prior to extraction, and atomically swapping the installed executable (including Windows `.old` swap).
- **Interactive TUI Overhaul (`internal/tui`):** Redesigned header with multi-line block-pixel `DENVORA SENTINEL` banner + live module readiness bar (compact responsive header below 86 columns), bordered `1`–`7` numbered tabs, symmetric equal-height Dashboard cards, bottom Quick Input prompt bar, expanded in-app CLI command quick-guide, and explicit **Scope & Authorization Warning** notices.

## [1.0.0] - 2026-12-04

### Added
- **v1.0 Stable Core Release:** Frozen CLI contract regression tests (`TestV10CLIContractFreeze`), automated multi-platform GitHub Release packaging workflow (`.github/workflows/release.yml` generating `tar.gz`/`zip` bundles with `LICENSE`/`NOTICE`/`README.md` + `SHA256SUMS`), and production installation & quickstart guides (`README.md`).
- **v0.8 Quality & Release Candidate QA:** Large-repository performance tests & benchmarks (`internal/app/perf_test.go`, 500-file multi-language traversal + vendor/binary/>2 MiB guards), full 7-tab multi-size TUI verification (`internal/tui/model/model_test.go`), third-party permissive license attribution audit (`NOTICE`), Threat Model hardening (`TM-06` strict CSP `script-src 'none'` meta tag on HTML reports, `TM-07` `0700`/`0600` SQLite history permissions), and documented Supported Environments & Known Limitations (`docs/USAGE-AND-WORKFLOW.md`).
- **v0.7 Reporting, SQLite History, SARIF & Policy Gates:** Pure-Go SQLite persistence (`internal/storage` via `modernc.org/sqlite`) storing sanitized scan metadata, redacted findings, retention pruning, and `DVS_DB_PATH` override; **SARIF 2.1.0** (`internal/report/sarif.go`) and accessible self-contained offline **HTML5** (`internal/report/html.go`) exporters across `dvs scan`/`secrets`/`audit-config`/`deps`/`code`/`git-history`/`domain`/`url` and `dvs report`; live `dvs history`, `dvs history clear --before <dur> --yes`, `dvs findings --scan-id --severity`, and `dvs init` (`.dvs.yaml` scaffolding) commands; updated `LocalService` snapshot persistence & TUI `Reports` view.
- **v0.6 Code Security Analyzer & Git History:** Embedded scoped Go/JS/TS/Python code security catalog (`rules/code.yaml`, 12 RE2 rules with explicit `[Heuristic]` labels and confidence levels), `internal/scanner/codeaudit` with comment-line, `yaml.SafeLoader` false-positive, inline `dvs:ignore`, and `*_test.go` confidence-downgrade handling plus `testdata/sample-code/` fixtures; Git commit-history & diff secret scanner (`internal/scanner/githistory`) with mandatory pre-output redaction (`secrets.BuildEvidence`) and optional pre-commit hook helper (`--print-hook`, `--install-hook`); wired `dvs code <path>`, `dvs git-history [path]`, and `dvs scan <path>`.
- **v0.5 Domain & URL Safety Inspector:** Passive multi-engine safety and infrastructure/tech fingerprinting (`internal/scanner/domain` covering `Lexical` homograph/typosquatting/userinfo checks, `DNS` A/AAAA/MX/NS/SPF/DMARC resolution, `RDAP` domain age/registrar, `TLS` cert validation, `HTTP` security headers & redirect traces, and passive `Tech` fingerprinting), strict `TM-09` SSRF private/loopback/metadata IP blocking (`ssrf.go`), `SAFE`/`CAUTION`/`RISKY` verdict & risk scoring (`internal/findings/domain.go`), `dvs domain <domain>` / `dvs url <url>` CLI commands with `--offline`/`--engines`/`--timeout`, TUI `Domain` tab (`d` interactive target input + breakdown), and mocked/offline tests across every engine.
- **v0.4 Dependency Auditor:** Manifest & lockfile parsers (`go.mod`, `package-lock.json`, `requirements.txt` in `internal/scanner/deps`), embedded offline advisory snapshot (`rules/advisories.yaml`), OSV.dev batch HTTP client (`querybatch` + `/v1/vulns/{id}` with bounded reads and graceful offline fallback), explicit distinction between vulnerable, not known vulnerable (`ADVISORY_CHECK_COMPLETE`), and unavailable advisory data (`ADVISORY_DATA_UNAVAILABLE`), `dvs deps <path> --offline` CLI & `LocalService` integration, and synthetic `testdata/sample-deps/` fixtures.
- **v0.3 Configuration Auditor:** Embedded configuration security rules (`rules/config.yaml`, `CFG-DOCKER-001..002`, `CFG-COMPOSE-001..003`, `CFG-APP-001..003`), shared engine helpers (`internal/scanner/engine/helpers.go`), `internal/scanner/configaudit` scanner with temporary Docker `USER root` awareness and prod-scoped debug check, live `dvs audit-config <path>` and multi-module `dvs scan <path>`, `testdata/sample-configs/` fixtures, and `gosec` CI test fixes (`G301`, `G304`).
- **v0.2 Secret Scanner MVP:** Safe local filesystem walker (`internal/scanner/engine` with symlink containment, 8 KiB binary detection, 2 MiB size limits, `.dvsignore` + `.dvs.yaml` exclusions), 9 embedded linear-time `RE2` secret rules (`rules/secrets.yaml`, `internal/rules`), strict pre-output redaction (`internal/scanner/secrets` + `# dvs:ignore` suppression), versioned JSON `1.0.0` and text reporters (`internal/report`), `LocalService` wiring for `dvs scan`, `dvs secrets`, `dvs rules`, `--fail-on` exit code `3`, live TUI `r` scan integration, and synthetic `testdata/` fixtures.
- **v0.1 CLI & TUI Foundation:** Core domain models (`internal/findings` for `Scan`, `Finding`, `Diagnostic`, `Summary`, `Report`), shared `internal/app.Service` boundary with clearly labeled sample preview data, full Cobra command tree (`scan`, `secrets`, `audit-config`, `deps`, `findings`, `history`, `report`, `rules`, `init`) with TTY detection, and responsive obsidian-themed Bubble Tea TUI shell (`internal/tui`) supporting `NO_COLOR`, search, detail view, help overlay, and small-terminal fallback.
- Go module (`go.mod`, Go 1.24+) and Phase 0 CLI foundation (`cmd/dvs/main.go`, `internal/version`, `internal/config`, `internal/cli` with `dvs version`, `dvs settings`, `dvs --help`, `.dvs.yaml` / `DVS_*` precedence loader, and documented exit codes).
- Cross-platform GitHub Actions CI (`.github/workflows/ci.yml`), CodeQL Go security scanning (`.github/workflows/codeql.yml`), `.golangci.yml` (`gosec`, `misspell`, `revive`), and `gomod` Dependabot coverage.
- Official **Denvora Sentinel** brand banner and square icon assets (`assets/denvora-sentinel-banner.*`, `assets/denvora-sentinel-icon.*`) aligned with the Denvora `D` mark.
- Community governance files: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) (Contributor Covenant v2.1) and Apache-2.0 [NOTICE](NOTICE).
- Comprehensive documentation suite: [docs/AUDIT-REPORT.md](docs/AUDIT-REPORT.md), [docs/CONFIG-SCHEMA.md](docs/CONFIG-SCHEMA.md), [docs/USAGE-AND-WORKFLOW.md](docs/USAGE-AND-WORKFLOW.md), [docs/RELEASE-PROCESS.md](docs/RELEASE-PROCESS.md), and [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).
- Phased release roadmap (`Phase 0` → `v1.0`) tracked with GitHub Milestones, Issues, and Project board.
- GitHub governance templates (`.github/PULL_REQUEST_TEMPLATE.md`, `.github/ISSUE_TEMPLATE/`, `.github/dependabot.yml`), `.gitignore`, and `.gitattributes`.

### Changed
- Expanded product roadmap (`docs/ROADMAP.md`, `docs/PRD.md`, `docs/CLI-SPECIFICATION.md`, `docs/SECURITY-RULES.md`, `docs/THREAT-MODEL.md`) to include `v0.5` **Domain & URL Safety Multi-Engine Inspector** (`dvs domain` / `dvs url` with SSRF redirect guards and passive tech fingerprinting) and long-term cybersecurity suite phases (`v1.5` Deep AppSec/SBOM, `v2.0` IaC/Cloud, `v2.5` Host Hardening/YARA/Log Forensics, `v3.0` Plugin SDK & Compliance Mapping).
- Aligned repository licensing to **Apache License 2.0** across `LICENSE`, `README.md`, and `CONTRIBUTING.md`.
- Overhauled `README.md` for international distribution and phased release clarity.
- Froze baseline specifications across `docs/PRD.md`, `docs/CLI-SPECIFICATION.md`, `docs/SYSTEM-ARCHITECTURE.md`, `docs/SECURITY-RULES.md`, and `docs/TUI-DESIGN.md` (including `dvs audit-config` rename, `--fail-on`, `dvs history clear`, JSON v1 schema, pure-Go `modernc.org/sqlite`, RE2/symlink/binary guards, redaction spec, and MVP secret rules).
- Codified mandatory Pull Request merges to `main`, atomic commit discipline, and English-first standards in `CONTRIBUTING.md` and `docs/DEVELOPMENT-PLAN.md`.
