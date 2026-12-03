# System Architecture

**Architecture style:** Modular monolith, CLI-first  
**Status:** Proposed

## 1. Goals

- Keep scanning and finding logic independent of presentation.
- Share the application core between CLI and TUI.
- Make scanners independently testable.
- Separate offline checks from network-dependent advisory lookups.
- Avoid requiring a web server or hosted service.

## 2. High-level architecture

```text
                    User
                     |
             +-------+--------+
             |                |
         CLI Commands      TUI (Bubble Tea)
             |                |
             +-------+--------+
                     |
              Application Core
                     |
        +------------+-------------+
        |            |             |
     Scanner      Findings      Reporter
     Registry      Model         Service
        |
   +----+----------------------------+
   |               |                |
Secrets Scanner  Config Audit   Dependency Audit
                 (later)         (later)

                     |
              Optional SQLite
               Scan History
```

The TUI must not contain detection rules. It requests operations from application services and renders their state.

## 3. Technology choices

| Layer | Choice | Reason |
|---|---|---|
| Language | Go | Cross-platform binaries, concurrency, filesystem support |
| CLI | Cobra | Subcommands, flags, help |
| TUI | Bubble Tea | Model-update-view architecture |
| Styling | Lipgloss | Consistent terminal styling |
| Components | Bubbles | Lists, tables, inputs, progress |
| Persistence | SQLite | Local history without a server |
| Rule config | YAML / Go structs | Readable rules and validation |
| Export | JSON | Stable machine-readable output |
| Optional analysis | Python later | Only for a clearly justified use case |

## 4. Suggested repository structure

```text
denvora-sentinel/
├── cmd/
│   └── dvs/
│       └── main.go
├── internal/
│   ├── app/
│   ├── cli/
│   ├── tui/
│   │   ├── model/
│   │   ├── views/
│   │   └── styles/
│   ├── scanner/
│   │   ├── engine/
│   │   └── secrets/
│   ├── findings/
│   ├── rules/
│   ├── report/
│   ├── storage/
│   └── config/
├── rules/
├── docs/
├── testdata/
│   ├── clean-project/
│   └── sample-secrets/
├── scripts/
├── go.mod
└── README.md
```

Create packages when there is real code to put in them. Do not create empty abstractions solely to match this diagram.

## 5. Core domain models

### Scan
- `ID`: stable scan identifier.
- `Target`: canonicalized local path.
- `StartedAt`, `FinishedAt`: timestamps.
- `Status`: queued, running, completed, failed, cancelled.
- `RuleSetVersion`: version used.
- `FindingCount`: summary count.

### Finding
- `ID`: stable identifier.
- `RuleID`: detection rule identifier.
- `Title`: concise title.
- `Description`: why the pattern matters.
- `Severity`: critical, high, medium, low, info.
- `Confidence`: high, medium, low.
- `Path`: relative path within target.
- `Line`: one-based line number when available.
- `Evidence`: redacted excerpt or safe description.
- `Remediation`: actionable mitigation.
- `References`: documentation identifiers or URLs.

Never place a complete raw secret value in a Finding.

## 6. Scanner contract

Each scanner should:
- Declare its name, version, and supported inputs.
- Receive a validated local scan target and context.
- Respect exclusions and cancellation.
- Return structured findings and non-fatal diagnostics.
- Avoid printing directly to stdout/stderr.
- Avoid changing scanned files.
- Never silently expand scope beyond the selected target.

## 7. Data flow

1. CLI/TUI validates user input.
2. Application service creates a scan request.
3. Scanner registry selects enabled scanners.
4. Scanner reads eligible files and evaluates rules.
5. Finding normalizer validates, redacts, and deduplicates results.
6. Optional storage saves sanitized metadata and findings.
7. Reporter serializes results.
8. CLI/TUI renders summary and output location.

## 8. Storage

SQLite may store scan metadata, sanitized findings, rule-set versions, timestamps, and status.

Do not store raw secret values, unnecessary full file contents, or credentials used to access external systems. Provide retention and clear-history controls.

## 9. Python integration policy

Python is not part of the MVP. If added later:
- Keep it as an optional worker process.
- Exchange versioned JSON over stdin/stdout or a protected temporary file.
- Avoid passing raw secrets; prefer redacted or derived data.
- Validate worker output against a schema.
- Handle a missing Python runtime gracefully.
- Do not make core Go functionality depend on Python.

## 10. Error handling

- Wrap errors with context internally.
- Show concise messages to users.
- Provide verbose diagnostics only when requested.
- Distinguish scan failure from an individual unreadable-file warning.
- Never include secret values in logs or error messages.

## 11. Testing strategy

- Unit tests for rule matching, exclusions, redaction, and normalization.
- Integration tests against synthetic fixture repositories.
- JSON schema and CLI output tests.
- TUI model tests for navigation and state transitions.
- Cross-platform CI builds.
