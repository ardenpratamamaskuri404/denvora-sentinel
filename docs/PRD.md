# Product Requirements Document

**Product:** Denvora Sentinel  
**Category:** CLI-first Application Security Toolkit  
**Status:** Draft — planning baseline  
**Document version:** 0.1

## 1. Overview

Denvora Sentinel is a cross-platform command-line security toolkit for developers and security learners. It inspects local software projects and presents actionable, explainable findings without requiring a web dashboard.

It provides two interfaces over one application core:
1. Direct CLI commands for quick checks and scripting.
2. An interactive terminal UI (TUI) for browsing scans, findings, history, modules, and settings.

## 2. Problem

Developers can unintentionally commit secrets, use vulnerable dependencies, or ship risky configuration and code patterns. Security tools can be fragmented, noisy, or difficult for beginners to interpret.

Sentinel aims to make selected defensive checks approachable while preserving technical detail and transparency.

## 3. Goals

- Deliver a dependable CLI on Windows, Linux, and macOS.
- Detect a useful initial set of exposed-secret patterns in local repositories.
- Explain findings with file location, evidence summary, confidence, severity, and remediation.
- Keep scanner logic independent from CLI/TUI presentation.
- Support machine-readable JSON output.
- Establish a foundation for additional defensive inspection modules.
- Make the project educational through transparent rules and documentation.

## 4. Non-goals

The initial product will not:
- Perform unauthorized remote scanning or exploitation.
- Attempt to log in using discovered credentials.
- Hide activity, evade detection, or establish persistence.
- Automatically modify source files or rotate credentials.
- Claim that a clean scan proves a project is secure.
- Replace a professional security assessment or mature SAST/SCA products.

## 5. Target users

### Primary
- Developers inspecting their own projects.
- Students learning application security.
- Small development teams needing lightweight local checks.

### Secondary
- System administrators reviewing local configuration and logs.
- Open-source maintainers checking repositories before release.

## 6. Product principles

1. CLI-first and keyboard-friendly.
2. Safe defaults and explicit scope.
3. Explainable, traceable findings.
4. Low-noise detection and documented limitations.
5. Stable output formats and predictable exit codes.
6. Modular design without premature abstraction.

## 7. Functional requirements

### FR-01: CLI foundation
- Provide `dvs --help` and `dvs version`.
- Validate arguments and show actionable errors.
- Support configuration and output paths.
- Provide documented exit codes.

### FR-02: Local project scan
- Accept a local directory path.
- Validate target existence and readability.
- Apply documented default exclusions.
- Show progress in interactive terminals.
- Summarize findings at completion.

### FR-03: Secret Scanner (MVP)
- Inspect supported text files in a local directory.
- Detect selected patterns for likely secrets.
- Skip binary files and common generated/vendor directories by default.
- Redact detected values in terminal output and reports.
- Include relative path, line number, rule ID, severity, confidence, and remediation.
- Support documented allowlists and exclusions.

### FR-04: Findings
- Assign a stable finding ID.
- Separate severity from confidence.
- Include title, description, evidence summary, and remediation.
- Never store the complete raw secret value.

### FR-05: Reports
- Export findings as JSON.
- Version the report schema.
- Later support locally generated HTML reports.
- Never include unredacted secret values in exports.

### FR-06: TUI
- Provide Dashboard, Findings, Scans, Modules, Reports, and Settings views.
- Support keyboard navigation and visible shortcuts.
- Adapt to narrow terminal dimensions.
- Use the same application services as direct CLI commands.

### FR-07: Scan history
- Store optional scan metadata and sanitized findings in SQLite.
- Allow history to be disabled.
- Never store raw credential values.
- Provide a clear-history operation.

## 8. Non-functional requirements

- Cross-platform builds for Windows, Linux, and macOS.
- No network access during local secret scanning.
- Predictable resource use on large repositories.
- Graceful handling of unreadable files and symlinks.
- Unit tests for rule matching, exclusions, redaction, and severity.
- Integration tests using synthetic fixture repositories.
- Clear documentation of supported file types and limitations.
- Readable contrast and keyboard-only operation.

## 9. MVP acceptance criteria

The MVP is complete when:
- `dvs version` and `dvs --help` work.
- `dvs scan <path>` scans a local test fixture.
- Secret matches show file and line locations.
- Secret values are redacted in all output.
- Exclusions are configurable and tested.
- JSON output validates against the documented schema.
- Tests cover positive, negative, and false-positive examples.
- Local secret scanning makes no network requests.

## 10. Success measures

- A new user can install and run a scan using the README.
- A finding is understandable without reading the source code.
- Results are reproducible with the same rule-set version.
- False-positive behavior is measured and documented.
- CLI and TUI show consistent scan results.

## 11. Risks and mitigations

| Risk | Mitigation |
|---|---|
| False positives | Confidence labels, allowlists, fixtures, and clear evidence |
| Secret leakage | Redaction by design and regression tests |
| Scope expansion | Milestones and explicit non-goals |
| TUI complexity | Build core and CLI first |
| Python runtime burden | Defer Python until justified |
| Stale advisory data | Show source and update timestamp; identify offline limitations |

## 12. Open decisions

- Exact supported secret patterns and provenance.
- Whether SQLite history is enabled by default.
- Minimum supported Go version.
- HTML report design and accessibility requirements.
- Whether a future Python worker is justified.
