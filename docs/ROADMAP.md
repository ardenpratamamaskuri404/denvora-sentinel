# Product Roadmap

**Product:** Denvora Sentinel  
**Approach:** Deliver a small, reliable tool first; expand only when each stage is tested.  
**Release & Branching Rules:** See [Release Process](RELEASE-PROCESS.md) and [Threat Model](THREAT-MODEL.md).

> Version numbers below are planning milestones, not a promise that features already exist.

## Phase 0 — Product foundation

**Target:** repository, governance, specification freeze, and technical baseline

- [x] Confirm product name (`Denvora Sentinel`), command name (`dvs`), and license (`Apache-2.0` + `NOTICE`).
- [x] Establish consistent brand assets (`assets/denvora-sentinel-*`), `CODE_OF_CONDUCT.md`, and Git PR/commit rules.
- [x] Freeze baseline specs (`PRD`, `CLI-SPECIFICATION`, `CONFIG-SCHEMA`, `SYSTEM-ARCHITECTURE`, `SECURITY-RULES`, `TUI-DESIGN`, `USAGE-AND-WORKFLOW`, `RELEASE-PROCESS`, `THREAT-MODEL`).
- [x] Create Go module (`go.mod`) and project skeleton (`cmd/dvs/main.go`).
- [x] Add linting, formatting, and cross-platform CI test workflow (`.github/workflows/ci.yml`, `codeql.yml`, `.golangci.yml`).
- [x] Add configuration loading (`.dvs.yaml` / env) and validation (`internal/config`).
- [x] Implement `dvs version`, `dvs settings`, and `dvs --help`.
- [x] Document build and local development steps.

**Exit criteria:** a clean cross-platform CLI skeleton builds and its tests pass.

## v0.1 — CLI and TUI foundation

- [x] Add Cobra command structure (`scan`, `secrets`, `audit-config`, `deps`, `findings`, `history`, `report`, `rules`, `settings`, `version`, `init`).
- [x] Add Bubble Tea application shell (`internal/tui/model`, `internal/tui/styles`).
- [x] Implement navigation and keyboard help (`Tab`/`Shift+Tab`, arrows, `/`, `?`, `Esc`, `q`).
- [x] Add dashboard using clearly labeled sample data (`[SAMPLE]` / `SAMPLE PREVIEW`).
- [x] Add terminal-size fallback behavior (`wide`, `medium`, `narrow`, and small-terminal fallback).
- [x] Define shared application service interfaces (`internal/app.Service`, `internal/findings`).

**Exit criteria:** CLI commands and TUI launch reliably; no scanner results are fabricated.

## v0.2 — Secret Scanner

- [x] Implement local directory traversal (`internal/scanner/engine`).
- [x] Implement file type and size safeguards (8 KiB null-byte binary sniff, 2 MiB default limit, symlink containment).
- [x] Implement default exclusions (`.dvs.yaml`, `.dvsignore`, built-in vendor defaults).
- [x] Add initial documented secret rules (`rules/secrets.yaml`, linear-time `RE2`).
- [x] Add redaction before output and storage (`internal/scanner/secrets/redact.go`).
- [x] Add JSON output (`internal/report`, schema `1.0.0`, `--fail-on` exit code `3`).
- [x] Add positive, negative, and false-positive fixtures (`testdata/clean-project`, `testdata/sample-secrets`).

**Exit criteria:** scanner detects its documented fixture patterns and never exposes full matched values.

## v0.3 — Configuration Auditor

- [x] Select supported configuration formats (`Dockerfile`, `compose.yaml`/`docker-compose.yml`, `.env`, `.yaml`/`.json`/`.toml`/`.conf`).
- [x] Define narrowly scoped checks (`rules/config.yaml`: `CFG-DOCKER-001..002`, `CFG-COMPOSE-001..003`, `CFG-APP-001..003`).
- [x] Add contextual explanations and remediation (`internal/scanner/configaudit`, temporary root-switch check, prod-only debug scope).
- [x] Add test fixtures for each rule (`testdata/sample-configs/`, `testdata/clean-project/`).

**Exit criteria:** all published configuration rules have tests and documented limitations.

## v0.4 — Dependency Auditor

- [ ] Support selected package manifests and lockfiles.
- [ ] Define advisory data source and update behavior.
- [ ] Add explicit online/offline modes.
- [ ] Report advisory references and data freshness.

**Exit criteria:** results distinguish vulnerable, not known vulnerable, and unavailable advisory data.

## v0.5 — Code Security Analyzer

- [ ] Select a limited set of supported languages.
- [ ] Define pattern-based checks and confidence levels.
- [ ] Add fixtures and known false-positive examples.
- [ ] Clearly label heuristic results.

**Exit criteria:** no rule claims exploitability from a weak pattern match alone.

## v0.6 — Reporting and history

- [ ] Finalize versioned JSON schema.
- [ ] Add optional SQLite history.
- [ ] Add scan detail and history views.
- [ ] Add local HTML report export.
- [ ] Add retention and clear-history controls.

**Exit criteria:** reports are sanitized, reproducible, and documented.

## v0.7 — CI/CD, SARIF, and policy gates

- [ ] Add SARIF 2.1.0 report output for GitHub Code Scanning and CI pipelines.
- [ ] Implement configurable `--fail-on <severity>` threshold (exit code `3`).
- [ ] Add `dvs history clear` and retention pruning commands.
- [ ] Add `dvs init` to scaffold a project `.dvs.yaml` configuration.

**Exit criteria:** CI pipelines can run `dvs` deterministically with reproducible SARIF/JSON output and documented exit codes.

## v0.8 — Quality and release candidate

- [ ] Cross-platform CI builds.
- [ ] Performance and large-repository tests.
- [ ] TUI tests across terminal sizes.
- [ ] Documentation review.
- [ ] Dependency and license review.
- [ ] Threat model review.

**Exit criteria:** known limitations and supported environments are documented.

## v1.0 — Stable release

- [ ] Stable CLI contract.
- [ ] Stable report schema.
- [ ] Installation instructions and release binaries.
- [ ] Security policy and contribution guide.
- [ ] Changelog and versioning process.
- [ ] Public release notes.

**Exit criteria:** users can install, run, interpret, and reproduce documented checks.

## Long-term possibilities

Consider only after v1.0:
- Optional Python analysis worker for a concrete use case.
- Additional language-specific rules.
- Editor or CI integrations.
- More report formats.
- Plugin interfaces for trusted third-party scanners.

Do not add a feature merely because it looks impressive in a dashboard. It must solve a defined user problem and meet the safety and quality requirements.
