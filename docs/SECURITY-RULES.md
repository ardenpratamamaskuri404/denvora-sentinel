# Security Rules and Detection Policy

**Purpose:** Define how Sentinel detects, classifies, and communicates security findings.  
**Status:** Initial policy draft

## 1. Core policy

Sentinel is a defensive inspection tool. Its initial checks operate on local files and project metadata. Each rule must have a clear purpose, safe scope, test fixtures, and documented limitations.

A detection is an indication that something deserves review; it is not automatically proof of exploitability.

## 2. Rule metadata

Each rule should define:

| Field | Meaning |
|---|---|
| `id` | Stable unique rule identifier |
| `title` | Short human-readable title |
| `description` | What the rule detects and why it matters |
| `module` | Scanner module |
| `severity` | Potential impact category |
| `confidence` | Confidence that the pattern was matched correctly |
| `file_types` | Supported file types |
| `references` | Authoritative explanatory references |
| `remediation` | Practical mitigation |
| `enabled_by_default` | Whether the rule runs by default |

## 3. Severity

Severity estimates potential impact, not certainty that a vulnerability exists.

| Level | Meaning |
|---|---|
| Critical | Potentially severe exposure requiring immediate review |
| High | Significant security concern that should be addressed promptly |
| Medium | Meaningful risk that should be reviewed and prioritized |
| Low | Limited or context-dependent concern |
| Info | Informational observation; not necessarily a vulnerability |

A rule should not use Critical or High without a documented rationale.

## 4. Confidence

| Level | Meaning |
|---|---|
| High | Strong match to a well-defined pattern |
| Medium | Pattern is suggestive but needs contextual review |
| Low | Heuristic indicator with substantial ambiguity |

Severity and confidence are separate. A high-severity rule with low confidence must be clearly presented as requiring validation.

## 5. Secret Scanner policy

The Secret Scanner may identify patterns resembling:
- API tokens and access keys.
- Private key material indicators.
- Passwords or credentials embedded in configuration.
- High-entropy strings in contexts that suggest a secret.

Requirements:
- Never print or export the complete matched value.
- Redact evidence before it reaches logs, storage, or presentation.
- Prefer contextual matching over broad generic patterns.
- Avoid treating every long string as a credential.
- Support safe exclusions and allowlists.
- Do not attempt to validate, use, or contact services with discovered credentials.
- Do not automatically modify files.

## 6. File scope and exclusions

Default exclusions should cover common generated or irrelevant directories, such as:
- `.git`
- `node_modules`
- `vendor`
- build and distribution output directories
- common cache directories

The exact default list must be configurable and documented. Symlink behavior must be explicit and tested. The scanner should not follow symlinks outside the selected target by default.

## 7. Dependency Auditor policy

When implemented:
- Parse supported manifests and lockfiles.
- Match package name and version against a reputable advisory source.
- Identify advisory source and data freshness.
- Distinguish no known advisory from no data available.
- Do not silently update dependencies.
- Make network access explicit and support offline mode.

## 8. Configuration Auditor policy

When implemented:
- Inspect supported local configuration formats.
- Report only documented checks.
- Explain context-dependent settings.
- Avoid printing environment variable values.
- Do not change configuration automatically.

## 9. Code Security Analyzer policy

When implemented:
- Use documented rules and test fixtures.
- Describe matches as potential risky patterns unless confirmed by stronger analysis.
- Avoid claims that simple pattern matching proves exploitability.
- Include language and framework scope for each rule.

## 10. False-positive management

- Include confidence and evidence.
- Allow narrowly scoped suppressions with a reason.
- Do not silently suppress findings.
- Test each rule against positive and negative fixtures.
- Track known false-positive cases in rule documentation.

## 11. Reporting and privacy

- Redact secrets before display, logging, persistence, or export.
- Avoid collecting telemetry by default.
- Keep scan history local and optional.
- Do not upload project contents.
- Explain any future network requests and their purpose.

## 12. Safe-use boundary

Use Sentinel only against local files and systems you own or are explicitly authorized to assess. The product must not add features for credential use, unauthorized access, stealth, evasion, persistence, exploitation, or disruption.
