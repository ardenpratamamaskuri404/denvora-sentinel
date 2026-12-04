# Security Policy

## Supported versions

| Version | Security Support | Notes |
|---|---|---|
| `v1.5.x` | Active | Current stable line with SLSA provenance attestations, Go AST SAST, SBOMs, and hardened updater |
| `v1.0.x` | Security critical only | Upgrade recommended via `dvs update` or prebuilt v1.5.x archives |
| `< v1.0.0` | Unsupported | Development milestones |

## Verifying binary integrity & supply-chain provenance

Every official Denvora Sentinel binary archive, CycloneDX/SPDX SBOM, and container image (`ghcr.io`) is built deterministically on GitHub Actions from a reviewed commit on `main` (enforced via branch & tag rulesets) and cryptographically attested using Sigstore OIDC (`actions/attest-build-provenance`).

Verify any downloaded release archive before running it:

```bash
# Verify cryptographic SLSA build provenance against the official repository workflow
gh attestation verify denvora-sentinel_1.5.2_windows_amd64.zip --owner ardenpratamamaskuri404
# Or verify SHA-256 checksums
sha256sum -c SHA256SUMS --ignore-missing
```

Verify the official container image provenance:

```bash
gh attestation verify oci://ghcr.io/ardenpratamamaskuri404/denvora-sentinel:1.5.2 --owner ardenpratamamaskuri404
```

For zero-trust verification, you can build directly from audited source code:

```bash
git clone --branch v1.5.2 --depth 1 https://github.com/ardenpratamamaskuri404/denvora-sentinel.git
cd denvora-sentinel && CGO_ENABLED=0 go build -trimpath -buildvcs=false ./cmd/dvs
```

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
