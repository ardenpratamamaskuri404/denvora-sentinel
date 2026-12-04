<div align="center">
  <img src="assets/denvora-sentinel-banner.png" alt="Denvora Sentinel — Inspect. Understand. Secure." width="100%" />

  <p>
    <strong>CLI-first Application Security Toolkit for Developers & Security Practitioners</strong>
  </p>

  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue.svg?style=flat-square" alt="License: Apache-2.0" /></a>
    <img src="https://img.shields.io/badge/Language-Go%201.26+-00ADD8.svg?style=flat-square&logo=go&logoColor=white" alt="Go 1.26+" />
    <img src="https://img.shields.io/badge/Interface-CLI%20%2B%20Bubble%20Tea%20TUI-111827.svg?style=flat-square" alt="CLI and TUI" />
    <img src="https://img.shields.io/badge/Release-v1.5.3-brightgreen.svg?style=flat-square" alt="Release: v1.5.3" />
  </p>
</div>

---

**Denvora Sentinel** (`dvs`) is an open-source, cross-platform cybersecurity toolkit designed to inspect local software repositories, detect exposed secrets, audit configurations and dependencies, perform Go AST SAST analysis, export CycloneDX/SPDX SBOMs, and evaluate domain/URL safety with Threat-Intel enrichment — directly from your terminal.

> **Project Status:** **`v1.5.3` Hardened Supply-Chain, Full-Screen TUI & Deep Threat-Intel Release** (`Phase 0` through `v1.5.3` complete — SLSA build provenance attestations, deterministic builds, full-viewport monochrome TUI, keyless Cloudflare DoH Threat-Intel + HTTP payload malware checks, Go AST SAST, SBOMs, and `dvs update`). Long-term expansions (`v2.0`–`v3.0`) are tracked in [docs/ROADMAP.md](docs/ROADMAP.md).

---

## Core Design Principles

- **CLI-First, Automation-Ready:** Every core capability works cleanly from direct commands with deterministic exit codes and machine-readable output.
- **Interactive Terminal UI (Optional):** A keyboard-first [Bubble Tea](https://github.com/charmbracelet/bubbletea) TUI for exploring scans, findings, modules, history, and reports — powered by the exact same core engine as CLI commands.
- **Redacted by Design:** Raw secret values must never be printed to terminal output, stored in SQLite scan history, or exported into reports.
- **Explainable & Honest Results:** Every finding separates **severity** from **confidence**, states why it matters, provides practical remediation, and distinguishes confirmed matches from heuristic hints.
- **Safe & Defensive by Default:** Local-only file inspection with zero telemetry, zero automatic source modification, and explicit opt-in for any future online advisory lookups.

---

## Purpose & How It Works

Denvora Sentinel gives developers, cybersecurity learners, and small engineering teams a single terminal tool to catch exposed secrets, risky configs, and vulnerable dependencies **before code leaves a workstation or merges in CI**.

1. **Validate & Configure:** Resolves CLI flags, `DVS_*` environment variables, and `.dvs.yaml` / `.dvsignore`, then canonicalizes the local target directory.
2. **Walk Safely:** Traverses eligible files while skipping binary files, oversized blobs (`> 2 MiB`), vendor directories, and symlinks by default.
3. **Inspect & Redact:** Evaluates linear-time `RE2` rules and scoped auditors, immediately masking secret values (`[REDACTED]` / `4****4`) before creating `Finding` records.
4. **Present & Export:** Renders results cleanly in the terminal, optional Bubble Tea TUI, optional pure-Go SQLite history, or versioned `JSON`, `HTML`, and `SARIF 2.1.0` reports.

Read the full walkthrough in [docs/USAGE-AND-WORKFLOW.md](docs/USAGE-AND-WORKFLOW.md) and security mitigations in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

---

## Security Modules & Roadmap

| Module | Purpose | Target Release | Status |
|---|---|---:|---:|
| **Secret Scanner** | Detect exposed tokens, API keys, and private key indicators in local files with strict redaction | `v0.2` | Implemented |
| **Configuration Auditor** | Inspect `.env`, Docker/Compose, and app configs for risky security defaults | `v0.3` | Implemented |
| **Dependency Auditor** | Check manifests and lockfiles against security advisories with explicit `--offline` support | `v0.4` | Implemented |
| **Domain & URL Safety Inspector** | Multi-engine domain/URL safety verdict (`SAFE`/`CAUTION`/`RISKY`), tech fingerprinting, and passive Threat-Intel IOC lookups | `v1.5` | Implemented |
| **Code, Go AST SAST & Git History** | Scoped Go/JS/TS/Python rules, Go AST taint/TLS/HTTP analysis, plus Git commit-history secret scanning | `v1.5` | Implemented |
| **SBOM & Self-Update** | Export `CycloneDX 1.5` & `SPDX 2.3` JSON SBOMs (`dvs sbom`) and SHA-256 verified upgrades (`dvs update`) | `v1.5` | Implemented |
| **Reporting, History & Policy** | JSON `1.0.0`, pure-Go SQLite history, self-contained HTML, SARIF 2.1.0, `dvs init`, `--fail-on` CI gates | `v0.7` | Implemented |
| **Cybersecurity Suite Expansion** | IaC/Cloud CSPM (`v2.0`), Host Hardening/YARA/Logs (`v2.5`), Plugin SDK (`v3.0`) | `v2.0`–`v3.0` | Long-term |

---

## Installation

### Option 1: Prebuilt Release Binaries (Recommended)

Download the archive for your OS/architecture from [GitHub Releases](https://github.com/ardenpratamamaskuri404/denvora-sentinel/releases) (`linux/amd64`, `linux/arm64`, `windows/amd64`, `darwin/amd64`, `darwin/arm64`), verify checksums against `SHA256SUMS`, and add `dvs` to your `PATH`:

```bash
# Linux / macOS provenance & checksum verification & install
gh attestation verify denvora-sentinel_1.5.3_linux_amd64.tar.gz --owner ardenpratamamaskuri404
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf denvora-sentinel_1.5.3_linux_amd64.tar.gz
sudo mv dvs /usr/local/bin/dvs
dvs version
```

On Windows PowerShell:

```powershell
gh attestation verify .\denvora-sentinel_1.5.3_windows_amd64.zip --owner ardenpratamamaskuri404
Get-FileHash .\denvora-sentinel_1.5.3_windows_amd64.zip -Algorithm SHA256
Expand-Archive .\denvora-sentinel_1.5.3_windows_amd64.zip -DestinationPath D:\dvs
dvs.exe version
```

Already installed from an earlier release (`v1.0.0+`)? Upgrade automatically with HTTPS origin locking & SHA-256 checksum verification:

```bash
dvs update --check   # Check latest GitHub Release without installing
dvs update           # Verify HTTPS GitHub origin + SHA256SUMS and replace dvs binary atomically
```

### Option 2: Install via Go Toolchain (`Go 1.26+`, no CGO required)

```bash
go install github.com/ardenpratamamaskuri404/denvora-sentinel/cmd/dvs@v1.5.3
dvs version
```

### Option 3: Container Image (`ghcr.io` GitHub Packages)

```bash
gh attestation verify oci://ghcr.io/ardenpratamamaskuri404/denvora-sentinel:1.5.3 --owner ardenpratamamaskuri404
docker run --rm --network=none --read-only --cap-drop=ALL -v "$(pwd):/workspace:ro" ghcr.io/ardenpratamamaskuri404/denvora-sentinel:1.5.3 scan /workspace --no-history --offline
```

### Option 4: Build From Source

```bash
git clone https://github.com/ardenpratamamaskuri404/denvora-sentinel.git
cd denvora-sentinel
go build -trimpath -o dvs ./cmd/dvs
./dvs version
```

---

## Quickstart (CLI & TUI Usage)

Launch the interactive terminal interface:

```bash
dvs
```

Run direct CLI inspections and exports:

```bash
# Inspect version and build metadata
dvs version

# One-command smart check (auto-detects local folder, domain, or URL)
dvs check .
dvs check example.com
dvs check https://example.com/login

# Run enabled local scanners on the current project (Secrets, Config, Deps, Code + Go AST SAST)
dvs scan .

# Run only the Secret Scanner with JSON export
dvs secrets . --format json --output ./sentinel-report.json

# Audit risky application configuration files
dvs audit-config ./deploy

# Inspect dependencies offline or via OSV advisories, and export CycloneDX / SPDX SBOM
dvs deps . --offline
dvs sbom . --format cyclonedx --output ./sbom-cyclonedx.json
dvs sbom . --format spdx --output ./sbom-spdx.json

# Assess domain / URL safety, tech stack & Threat-Intel IOC feeds
dvs domain example.com
dvs url https://example.com/login --offline

# Run Go AST SAST + JS/Python code checks & Git history secret scan
dvs code .
dvs git-history . --max-commits 100
dvs git-history --print-hook

# Self-update installed binary cleanly from GitHub Releases
dvs update --check
dvs update

# Export a saved scan report (JSON, self-contained HTML, or SARIF 2.1.0)
dvs history
dvs findings --severity high
dvs report --scan-id <id> --format html --output ./sentinel-report.html
dvs report --format sarif --output ./sentinel.sarif
dvs init
```

*Note: `dvs` runs natively in your terminal across Windows, Linux, and macOS — no browser or web server required.*

---

## Phased Release Roadmap

Denvora Sentinel follows a disciplined, milestone-driven release strategy where each stage ships with tests, fixtures, and documented limitations:

| Phase | Milestone | Focus |
|---|---|---|
| **Phase 0** | Foundation *(Done)* | Brand consistency, Apache-2.0 governance, repo audit, Go module skeleton, `dvs version`, CI pipeline |
| **v0.1** | CLI & TUI Shell *(Done)* | Cobra command tree, shared `internal/app` core interfaces, responsive Bubble Tea TUI shell |
| **v0.2** | Secret Scanner *(Done)* | Safe local walker, binary/size/symlink guards, RE2 rules, redaction pipeline, JSON schema v1 |
| **v0.3** | Configuration Auditor *(Done)* | Narrowly scoped Docker/Compose/`.env`/app config checks with contextual remediation & fixtures |
| **v0.4** | Dependency Auditor *(Done)* | Manifest/lockfile parsing, explicit online/offline advisory resolution & freshness metadata |
| **v0.5** | Domain & URL Safety *(Done)* | Multi-engine domain/URL safety check (`Lexical`, `DNS`, `RDAP`, `TLS`, `HTTP`, `Tech Fingerprint`) |
| **v0.6** | Code & Git History *(Done)* | Scoped language rules with heuristic labeling + `dvs git-history` commit leak scanning |
| **v0.7** | History, HTML & SARIF *(Done)* | Pure-Go SQLite history, HTML reports, SARIF 2.1.0, `--fail-on` CI gates, `dvs init` |
| **v0.8** | Release Candidate *(Done)* | Large-repo benchmarks, multi-size TUI verification, cross-platform release builds, threat review |
| **v1.0** | Stable Core Release *(Done)* | Frozen CLI/report contracts, automated release packages (`SHA256SUMS`), install guide, changelog |
| **v1.5** | AppSec, SBOM & UX *(Done)* | Go AST SAST, CycloneDX/SPDX SBOM (`dvs sbom`), Threat-Intel IOCs, `dvs check`, `dvs update`, TUI overhaul |
| **v2.0–v3.0** | Long-Term Cybersecurity Suite | IaC/Container/Cloud (`v2.0`), Host Hardening/YARA/Logs (`v2.5`), Plugin SDK (`v3.0`) |

See [docs/ROADMAP.md](docs/ROADMAP.md) and [docs/AUDIT-REPORT.md](docs/AUDIT-REPORT.md) for full acceptance criteria and technical details.

---

## Technology Stack

- **Core Language:** Go (`1.26+`, `CGO_ENABLED=0`)
- **CLI Framework:** Cobra
- **Interactive TUI:** Bubble Tea, Lipgloss, Bubbles
- **Local Persistence:** Pure-Go SQLite (optional, sanitized metadata only)
- **Rule & Config Format:** YAML & Go structs (`RE2` linear-time regex)
- **Interchange & Reports:** Versioned JSON, HTML, and SARIF 2.1.0

*Note: Python is intentionally excluded from the v0.x/v1.0 core so `dvs` remains a fast, single-binary, cross-platform tool.*

---

## Documentation

| Document | Description |
|---|---|
| [Usage & System Workflow](docs/USAGE-AND-WORKFLOW.md) | Purpose, intended use cases, CLI/TUI workflows, and end-to-end pipeline |
| [Release Process](docs/RELEASE-PROCESS.md) | Branching strategy (`main`, `feat/*`, `release/*`), SemVer, and Apache-2.0 compliance |
| [Threat Model](docs/THREAT-MODEL.md) | Trust boundaries, threat vectors, and mandatory security controls |
| [Audit Report](docs/AUDIT-REPORT.md) | Comprehensive repository, architecture, CLI, and security audit findings |
| [Product Requirements](docs/PRD.md) | Product goals, non-goals, functional/non-functional requirements, and MVP gates |
| [System Architecture](docs/SYSTEM-ARCHITECTURE.md) | Modular monolith boundaries, domain models, scanner contract, and data flow |
| [CLI Specification](docs/CLI-SPECIFICATION.md) | Commands, flags, exit codes, and JSON/SARIF output contracts |
| [Configuration Schema](docs/CONFIG-SCHEMA.md) | `.dvs.yaml`, `.dvsignore`, validation rules, and `DVS_*` environment variables |
| [TUI Design](docs/TUI-DESIGN.md) | Terminal views, keyboard navigation, responsive layout, and accessibility |
| [Security Rules](docs/SECURITY-RULES.md) | Detection policy, redaction spec, MVP rule catalog, and safe-use boundaries |
| [Roadmap](docs/ROADMAP.md) | Phased milestone definitions from Phase 0 through v3.0 |
| [Development Plan](docs/DEVELOPMENT-PLAN.md) | Engineering sequence, definition of done, and workflow standards |
| [Code of Conduct](CODE_OF_CONDUCT.md) | Community standards and enforcement expectations |
| [Changelog](CHANGELOG.md) | Release and milestone change log |

---

## Contributing & Repository Rules

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) and our [Code of Conduct](CODE_OF_CONDUCT.md) before opening a pull request.

- **English Default:** All code, documentation, comments, commit messages, and PRs must be in English.
- **Pull Requests Required for `main`:** Direct pushes or development on `main` are prohibited; all changes merge via reviewed Pull Requests.
- **Atomic Commits:** Commit every addition, edit, fix, or documentation change cleanly and promptly.
- **Synthetic Test Secrets Only:** Never commit real credentials, keys, or proprietary data.

---

## Security & Responsible Use

Use Denvora Sentinel **only** on files, repositories, and systems you own or have explicit authorization to inspect. Sentinel is strictly a defensive inspection tool and must not be used or extended for unauthorized access, credential exploitation, stealth, evasion, or disruption.

To report a security vulnerability in Sentinel itself, please follow [SECURITY.md](SECURITY.md).

---

## License

Denvora Sentinel is licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE) and [NOTICE](NOTICE) for full license and attribution details.
