<div align="center">
  <img src="assets/denvora-sentinel-banner.png" alt="Denvora Sentinel — Inspect. Understand. Secure." width="100%" />

  <p>
    <strong>CLI-first Application Security Toolkit for Developers & Security Practitioners</strong>
  </p>

  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-blue.svg?style=flat-square" alt="License: Apache-2.0" /></a>
    <img src="https://img.shields.io/badge/Language-Go%201.24+-00ADD8.svg?style=flat-square&logo=go&logoColor=white" alt="Go 1.24+" />
    <img src="https://img.shields.io/badge/Interface-CLI%20%2B%20Bubble%20Tea%20TUI-111827.svg?style=flat-square" alt="CLI and TUI" />
    <img src="https://img.shields.io/badge/Status-Phase%200%20%E2%80%94%20Foundation-orange.svg?style=flat-square" alt="Status: Phase 0" />
  </p>
</div>

---

**Denvora Sentinel** (`dvs`) is an open-source, cross-platform application security toolkit designed to inspect local software repositories, surface risky configuration or dependency patterns, detect exposed secrets, and produce clear, explainable findings directly from the terminal.

> **Project Status:** **Phase 0 (Architecture & Foundation).** Capabilities described below represent the active engineering specification and phased release roadmap. Features are tracked milestone-by-milestone in [docs/ROADMAP.md](docs/ROADMAP.md) and audited in [docs/AUDIT-REPORT.md](docs/AUDIT-REPORT.md).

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

## Planned Security Modules

| Module | Purpose | Target Release | Priority |
|---|---|---:|---:|
| **Secret Scanner** | Detect exposed tokens, API keys, and private key indicators in local files with strict redaction | `v0.2` | P0 |
| **Security Reporter** | Versioned JSON, local HTML, and CI-ready SARIF 2.1.0 report exports | `v0.2` / `v0.6` / `v0.7` | P1 |
| **Configuration Auditor** | Inspect `.env`, Docker/Compose, and app configs for risky security defaults | `v0.3` | P1 |
| **Dependency Auditor** | Check manifests and lockfiles against security advisories with explicit `--offline` support | `v0.4` | P1 |
| **Code Security Analyzer** | Scoped, fixture-tested pattern checks with clear heuristic confidence labels | `v0.5` | P2 |
| **Log Analyzer** | Summarize security-relevant patterns in user-provided log files | Post-MVP | P2 |

---

## Planned CLI & TUI Usage

Launch the interactive terminal interface:

```bash
dvs
```

Run direct CLI inspections and exports:

```bash
# Inspect version and build metadata
dvs version

# Run enabled local scanners on the current project
dvs scan .

# Run only the Secret Scanner with JSON export
dvs secrets . --format json --output ./sentinel-report.json

# Audit risky application configuration files
dvs audit-config ./deploy

# Inspect dependencies (offline or explicit advisory lookup)
dvs deps . --offline

# Export a saved scan report
dvs report --scan-id <id> --format html --output ./sentinel-report.html
```

*Note: `dvs` runs natively in your terminal across Windows, Linux, and macOS — no browser or web server required.*

---

## Phased Release Roadmap

Denvora Sentinel follows a disciplined, milestone-driven release strategy where each stage ships with tests, fixtures, and documented limitations:

| Phase | Milestone | Focus |
|---|---|---|
| **Phase 0** | Foundation *(Current)* | Brand consistency, Apache-2.0 governance, repo audit, Go module skeleton, `dvs version`, CI pipeline |
| **v0.1** | CLI & TUI Shell | Cobra command tree, shared `internal/app` core interfaces, responsive Bubble Tea TUI shell |
| **v0.2** | Secret Scanner | Safe local walker, binary/size/symlink guards, RE2 rules, redaction pipeline, JSON schema v1 |
| **v0.3** | Configuration Auditor | Narrowly scoped config checks with contextual remediation and fixture suites |
| **v0.4** | Dependency Auditor | Manifest/lockfile parsing, explicit online/offline advisory resolution & freshness metadata |
| **v0.5** | Code Security Analyzer | Scoped language rules with strict false-positive testing and heuristic labeling |
| **v0.6** | History & HTML Reports | Pure-Go SQLite sanitized scan history, self-contained HTML reports, TUI history/detail views |
| **v0.7** | CI/CD & Policy Gates | SARIF 2.1.0 export, `--fail-on <severity>` exit gates, `dvs history clear`, `dvs init` |
| **v0.8** | Release Candidate | Large-repo benchmarks, multi-size TUI verification, cross-platform release builds, threat review |
| **v1.0** | Stable Release | Frozen CLI/report contracts, verified release binaries, changelog, and public release notes |

See [docs/ROADMAP.md](docs/ROADMAP.md) and [docs/AUDIT-REPORT.md](docs/AUDIT-REPORT.md) for full acceptance criteria and technical details.

---

## Technology Stack

- **Core Language:** Go (`1.24+`)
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
| [Roadmap](docs/ROADMAP.md) | Phased milestone definitions from Phase 0 to v1.0 |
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
