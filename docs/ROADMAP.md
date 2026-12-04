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

- [x] Support selected package manifests and lockfiles (`go.mod`, `package-lock.json`, `requirements.txt`).
- [x] Define advisory data source (`OSV.dev` `/v1/querybatch`) and built-in offline snapshot (`rules/advisories.yaml`).
- [x] Add explicit online/offline modes (`--offline`, `scan.offline`, fallback diagnostics).
- [x] Report advisory references and data freshness (`ADVISORY_CHECK_COMPLETE` vs `ADVISORY_DATA_UNAVAILABLE`).

**Exit criteria:** results distinguish vulnerable, not known vulnerable, and unavailable advisory data.

## v0.5 — Domain & URL Safety Multi-Engine Inspector

- [x] Add `dvs domain <domain>` and `dvs url <url>` commands plus TUI domain/URL inspection view.
- [x] Build modular inspection engines:
  - Lexical & phishing heuristics (`--offline` capable: IDN homograph `xn--`, typosquatting similarity, suspicious URL structure).
  - DNS & email authentication engine (`A`/`AAAA`/`MX`/`NS`/`TXT`, `SPF`, `DMARC`, infra provider clues).
  - RDAP domain-age & registrar engine (flag newly registered high-risk domains).
  - TLS/SSL certificate engine (expiry, SANs, issuer, weak TLS `1.0`/`1.1` detection).
  - Safe HTTP headers, redirect chain & passive technology fingerprint engine (`Server`/CDN/framework clues without JS execution or payload downloads).
- [x] Enforce SSRF private-IP redirect guards, strict timeouts, and honest `SAFE` / `CAUTION` / `RISKY` verdict scoring.
- [x] Add fixture-driven offline/mocked tests for every engine.

**Exit criteria:** users can assess whether a domain or URL is safe to open, inspect per-engine verdicts and passive tech stack clues, and run `--offline` lexical checks safely.

## v0.6 — Code Security Analyzer & Git History

- [x] Select a limited set of supported languages (Go, JavaScript/TypeScript, Python).
- [x] Define pattern-based checks and confidence levels.
- [x] Add Git commit history & diff secret scanning (`dvs git-history`) plus optional pre-commit hook helper.
- [x] Add fixtures and known false-positive examples.
- [x] Clearly label heuristic results.

**Exit criteria:** no rule claims exploitability from a weak pattern match alone; historical commit leaks are flagged safely with redaction.

## v0.7 — Reporting, SQLite History, SARIF & Policy Gates

- [x] Finalize versioned JSON schema (`1.0.0`) and add SARIF 2.1.0 output for GitHub Code Scanning.
- [x] Add optional pure-Go SQLite history (`modernc.org/sqlite`) with sanitized metadata only.
- [x] Add scan detail, history views, `dvs history clear`, and retention pruning.
- [x] Add accessible self-contained local HTML report export.
- [x] Add `dvs init` to scaffold `.dvs.yaml` and verify `--fail-on <severity>` exit gates across CI.

**Exit criteria:** reports are sanitized, reproducible, and CI-ready across JSON, HTML, and SARIF.

## v0.8 — Quality and release candidate

- [x] Cross-platform CI builds.
- [x] Performance and large-repository tests.
- [x] TUI tests across terminal sizes.
- [x] Documentation review.
- [x] Dependency and license review.
- [x] Threat model review (including SSRF/redirect & local traversal controls).

**Exit criteria:** known limitations and supported environments are documented.

## v1.0 — Stable core release

- [x] Stable CLI contract (`scan`, `secrets`, `audit-config`, `deps`, `code`, `git-history`, `domain`, `url`, `findings`, `report`, `history`, `rules`, `init`).
- [x] Stable report schema (`JSON`, `HTML`, `SARIF`).
- [x] Installation instructions and packaged release binaries (`SHA256SUMS`).
- [x] Security policy, code of conduct, and contribution guide.
- [x] Changelog and versioning process.
- [x] Public release notes.

**Exit criteria:** users can install, run, interpret, and reproduce documented local and domain-safety checks.

---

## Long-term Cybersecurity Suite (`v1.5` → `v3.0`)

Planned major expansions built modularly on top of the `v1.0` core (tracked in [GitHub Project #2](https://github.com/users/ardenpratamamaskuri404/projects/2)):

### v1.5 — Deep AppSec, SBOM, Threat-Intel Feeds, UX & Supply-Chain Hardening *(Implemented in `v1.5.0`–`v1.5.3`)*
- [x] Go AST SAST structural & intra-procedural taint checks (`AST-GO-001..003`) for command/SQL/file sinks, `InsecureSkipVerify`, and unbounded HTTP servers.
- [x] SBOM generation (`CycloneDX 1.5` JSON and `SPDX 2.3` JSON via `dvs sbom`).
- [x] Keyless Threat-Intel DNS (`Cloudflare Security DoH 1.1.1.2`) + optional `URLhaus` IOC feed (`DVS_URLHAUS_AUTH_KEY`), `www.` parent apex DNS posture inheritance, and passive HTTP payload/script malware inspection (`DOM-HTTP-EXECUTABLE-PAYLOAD`, `DOM-HTTP-HIDDEN-IFRAME`, `DOM-HTTP-CREDENTIAL-EXFIL`, `DOM-HTTP-OBFUSCATED-LOADER`, `DOM-HTTP-CRYPTOMINER`).
- [x] Smart unified target check (`dvs check`), HTTPS origin-locked SHA-256 self-updater (`dvs update`), full-screen monochrome TUI with `[INFO]` counters and complete scrollable Domain findings breakdown.
- [x] SLSA Build Provenance Attestation (`actions/attest-build-provenance`), deterministic reproducible archives (`SOURCE_DATE_EPOCH`), SHA-pinned CI actions & Docker digests, and tag protection (`TM-10`).

### v2.0 — Infrastructure, IaC & Authorized Cloud Posture
- [ ] IaC scanner (`dvs iac`): Terraform (`.tf`), Kubernetes/Helm, and GitHub Actions workflow security audit.
- [ ] Container tarball/image layer inspection (`dvs container`).
- [ ] Read-only authorized cloud posture checks (`dvs cloud` for AWS, GCP, Cloudflare).

### v2.5 — Blue-Team Host Hardening, YARA & Log Forensics
- [ ] Local host hardening audit (`dvs host`: SSH config, listening ports, firewall state, sensitive file permissions).
- [ ] YARA & webshell/backdoor triage scanner (`dvs yara`).
- [ ] Log forensics & IoC hunter (`dvs logs` for Nginx, Apache, Auth/Syslog, CloudTrail).

### v3.0 — Plugin SDK, Compliance & Optional AI/Python Worker
- [ ] Open plugin SDK (custom YAML, YARA, OPA/Rego policies, and gRPC/JSON external workers including optional Python ML/DFIR worker).
- [ ] Compliance framework mapping (`OWASP Top 10`, `CWE`, `CIS Benchmark`, `SOC 2` evidence views).
- [ ] Executive multi-module posture summary reports.

Do not add a feature merely because it looks impressive in a dashboard. Every module must solve a defined defensive cybersecurity problem and uphold Sentinel's safety, redaction, and honesty guarantees.
