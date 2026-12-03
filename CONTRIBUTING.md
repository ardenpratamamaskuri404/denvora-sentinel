# Contributing

Thanks for your interest in Denvora Sentinel.

## Before contributing

- Read the [README](README.md).
- Review the [Product Requirements](docs/PRD.md).
- Follow the [System Architecture](docs/SYSTEM-ARCHITECTURE.md).
- Read the [Security Rules](docs/SECURITY-RULES.md).

## Contribution workflow

1. Open or select an issue describing the change.
2. Create a focused branch from the current development base.
3. Implement the change with tests.
4. Run formatting, tests, and relevant checks.
5. Update documentation if behavior changes.
6. Open a pull request describing motivation, implementation, tests, and limitations.

## Code expectations

- Keep packages focused and avoid unnecessary abstractions.
- Prefer clear names and small functions.
- Return useful errors; do not silently ignore failures.
- Do not print from scanner packages.
- Keep CLI/TUI presentation outside scanner logic.
- Add tests for bug fixes and new detection rules.

## Security-sensitive contributions

- Use synthetic secrets in tests and examples.
- Never commit real credentials, private keys, or personal data.
- Redact secret-like values before logging, storing, or exporting findings.
- Do not add features for unauthorized access, stealth, evasion, persistence, credential use, exploitation, or disruption.
- Explain network access and keep it opt-in where applicable.

## Pull request checklist

- [ ] The change has a clear purpose.
- [ ] Tests were added or updated.
- [ ] Formatting and tests pass.
- [ ] Documentation was updated.
- [ ] No real secrets or sensitive data were added.
- [ ] Known limitations are stated.
