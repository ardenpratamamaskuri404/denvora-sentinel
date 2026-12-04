# Changelog

All notable changes to **Denvora Sentinel** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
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
