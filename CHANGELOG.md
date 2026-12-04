# Changelog

All notable changes to **Denvora Sentinel** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Official **Denvora Sentinel** brand banner and square icon assets (`assets/denvora-sentinel-banner.*`, `assets/denvora-sentinel-icon.*`) aligned with the Denvora `D` mark.
- Comprehensive repository audit report ([docs/AUDIT-REPORT.md](docs/AUDIT-REPORT.md)) and phased release roadmap (`Phase 0` → `v1.0`).
- `.dvs.yaml` & `.dvsignore` specification ([docs/CONFIG-SCHEMA.md](docs/CONFIG-SCHEMA.md)).
- GitHub governance templates (`.github/PULL_REQUEST_TEMPLATE.md`, `.github/ISSUE_TEMPLATE/`, `.github/dependabot.yml`), `.gitignore`, and `.gitattributes`.

### Changed
- Aligned repository licensing to **Apache License 2.0** across `LICENSE`, `README.md`, and `CONTRIBUTING.md`.
- Overhauled `README.md` for international distribution and phased release clarity.
- Froze baseline specifications across `docs/PRD.md`, `docs/CLI-SPECIFICATION.md`, `docs/SYSTEM-ARCHITECTURE.md`, `docs/SECURITY-RULES.md`, and `docs/TUI-DESIGN.md` (including `dvs audit-config` rename, `--fail-on`, `dvs history clear`, JSON v1 schema, pure-Go `modernc.org/sqlite`, RE2/symlink/binary guards, redaction spec, and MVP secret rules).
- Codified mandatory Pull Request merges to `main`, atomic commit discipline, and English-first standards in `CONTRIBUTING.md` and `docs/DEVELOPMENT-PLAN.md`.
