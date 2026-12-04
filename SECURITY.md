# Security Policy

## Supported versions

During early development, security fixes are applied to the latest development version. A formal supported-version policy will be published with the first stable release.

## Reporting a vulnerability

Please do not publish sensitive vulnerability details in a public issue or pull request.

Report security vulnerabilities privately through GitHub Security Advisories:
- **Private Vulnerability Reporting:** https://github.com/ardenpratamamaskuri404/denvora-sentinel/security/advisories/new

Include:
- A concise description of the issue.
- Affected version or commit.
- Reproduction steps using a safe test environment.
- Potential impact.
- Suggested mitigation, if known.

Do not include real credentials, personal data, or data belonging to another party.

## Scope

Reports are welcome for vulnerabilities in Sentinel itself, including:
- Secret redaction failures.
- Unsafe file handling.
- Path traversal within local scan operations.
- Sensitive data exposure in logs, history, or reports.
- Dependency or build-chain issues.

## Safe harbor and authorization

Only test systems and data you own or have explicit permission to assess. Do not access, modify, or disrupt third-party systems or data while researching a report.
