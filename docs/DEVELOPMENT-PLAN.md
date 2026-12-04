# Development Plan

This document turns the product roadmap into a practical implementation sequence.

## 1. Working agreement

- **Never develop directly on `main`:** Keep `main` protected and release-ready. Every merge to `main` must go through a Pull Request.
- **Commit every change:** Every addition, edit, fix, test, or documentation update must be committed promptly in focused, atomic commits (Conventional Commits: `feat:`, `fix:`, `docs:`, `chore:`, `test:`, `refactor:`, `security:`).
- **English default:** Write all code, documentation, comments, commit messages, and PR descriptions in English for international usability.
- **Apache-2.0 baseline:** All source files, rules, and docs follow the Apache License 2.0.
- Make one focused change per pull request.
- Add tests with each scanner rule.
- Update docs when behavior or command syntax changes.
- Do not mark a feature complete until its acceptance criteria pass.

Suggested branch names:
- `feat/cli-foundation`
- `feat/tui-shell`
- `feat/secret-scanner`
- `test/secret-scanner-fixtures`
- `docs/installation`

## 2. Initial implementation sequence

### Task 1 — Repository setup
- Initialize the Go module.
- Add `cmd/dvs/main.go`.
- Add a minimal application entry point.
- Add `.gitignore`, `LICENSE`, and CI workflow.
- Verify build on the development machine.

### Task 2 — CLI foundation
- Add Cobra root command.
- Add `version` command.
- Add consistent error handling.
- Add unit tests for command setup and version output.

### Task 3 — Core models
- Define Scan, Finding, Severity, Confidence, and Diagnostic.
- Add validation and JSON serialization tests.
- Ensure Finding cannot contain raw secret material by design where possible.

### Task 4 — Scanner interface
- Define target validation and scanner contract.
- Implement safe local file walking.
- Add exclusions, cancellation, and file-size limits.
- Test unreadable files and symlink handling.

### Task 5 — Secret Scanner
- Add a small, documented initial rule set.
- Add synthetic test fixtures only; never commit real credentials.
- Implement redaction before any output.
- Add regression tests ensuring raw values do not appear in terminal or JSON output.

### Task 6 — TUI shell
- Add Bubble Tea model and navigation.
- Build header, navigation, content region, and footer.
- Use fixture data only until real services are connected.
- Add terminal-size handling and keyboard tests.

### Task 7 — Connect services
- Connect scan status and findings to the TUI.
- Add progress and cancellation.
- Ensure CLI and TUI call the same application service.

## 3. Definition of done

A task is done only when:
- Code is formatted and linted.
- Tests pass.
- Errors are handled.
- No secrets or sensitive file contents leak into logs.
- Documentation is updated.
- The feature works without requiring an undocumented external service.

## 4. AI-assisted development rules

AI coding agents must:
- Read the project documentation before changing architecture.
- Treat this repository's docs as the product source of truth.
- Ask before changing product scope or public CLI behavior.
- Never invent completed features, test results, or security guarantees.
- Add tests for new detection logic.
- Use synthetic credentials in tests.
- Never introduce network scanning, credential validation, stealth, or exploit functionality.
- Summarize changed files, tests run, and known limitations.

## 5. Local build & verification

Requirements: **Go 1.24+** (`CGO_ENABLED=0` supported for all Phase 0 / `v0.x` packages).

```bash
# Format, vet, and run unit tests
gofmt -w .
go vet ./...
go test -count=1 ./...

# Build local binary
go build -o dvs ./cmd/dvs      # Linux/macOS
go build -o dvs.exe ./cmd/dvs  # Windows

# Verify CLI foundation
./dvs --help
./dvs version
./dvs settings
```

## 6. First milestone checklist

- [x] Go module initialized (`go.mod` targeting Go 1.24+).
- [x] `dvs --help` works.
- [x] `dvs version` works (and `dvs settings` displays resolved non-secret configuration).
- [x] Core domain models (`Scan`, `Finding`, `Diagnostic`, `Report`) are tested (`internal/findings`).
- [x] Local target validation is implemented (`internal/scanner/engine`).
- [x] Initial Secret Scanner design is reviewed (`docs/SECURITY-RULES.md` + `docs/THREAT-MODEL.md`).
- [x] TUI shell is prototyped after CLI foundation (`internal/tui`, `internal/app`).
