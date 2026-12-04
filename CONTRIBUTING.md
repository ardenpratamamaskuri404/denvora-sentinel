# Contributing

Thanks for your interest in Denvora Sentinel.

## Before contributing

- Read the [Code of Conduct](CODE_OF_CONDUCT.md).
- Read the [README](README.md) and [Usage Guide & System Workflow](docs/USAGE-AND-WORKFLOW.md).
- Review the [Product Requirements](docs/PRD.md).
- Follow the [System Architecture](docs/SYSTEM-ARCHITECTURE.md) and [Release Process](docs/RELEASE-PROCESS.md).
- Read the [Security Rules](docs/SECURITY-RULES.md) and [Threat Model](docs/THREAT-MODEL.md).

## Repository rules

1. **English by default:** All source code, comments, documentation, commit messages, and pull requests must be written in clear English for an international audience.
2. **Pull Requests required for `main`:** Never commit or push directly to `main`. All changes must be developed on a dedicated branch and merged into `main` via a Pull Request.
3. **Commit every change:** Commit every addition, edit, bugfix, refactor, or documentation update promptly using small, focused commits (Conventional Commits recommended, e.g. `feat:`, `fix:`, `docs:`, `chore:`, `test:`, `security:`). Do not leave changes uncommitted across unrelated tasks.

## Contribution workflow

1. Open or select an issue describing the change.
2. Create a focused branch from `main` (e.g. `feat/cli-foundation`, `fix/redaction-edge-case`, `docs/roadmap-update`).
3. Implement the change with tests and commit each logical step as you go.
4. Run formatting, linting, and tests locally.
5. Update documentation if behavior or CLI contracts change.
6. Open a pull request into `main` describing motivation, implementation, tests, and known limitations.

## License

By contributing to Denvora Sentinel, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE) (see also [NOTICE](NOTICE)). New Go source files should include:

```go
// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0
```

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
