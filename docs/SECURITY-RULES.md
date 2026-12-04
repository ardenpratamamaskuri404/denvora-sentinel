# Security Rules and Detection Policy

**Purpose:** Define how Sentinel detects, classifies, redacts, and communicates security findings.  
**Status:** Active policy (`Phase 0` → `v1.5.3`)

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
- Execute all patterns via Go's linear-time `RE2` (`regexp`) engine to prevent ReDoS.
- Support safe exclusions and allowlists.
- Do not attempt to validate, use, or contact services with discovered credentials.
- Do not automatically modify files.

### 5.1 Standard redaction specification

All secret-like matches must pass through a deterministic redactor before constructing a `Finding`:
- **Length `<= 12` characters:** Replace the entire secret token with `[REDACTED]` so short values cannot be reconstructed from prefix/suffix hints.
- **Length `> 12` characters:** Preserve at most the first `4` and last `4` characters separated by `****` (e.g., `AKIA****MPLE`, `ghp_****9a2f`).
- **Private key blocks:** Emit only the header marker (e.g., `-----BEGIN RSA PRIVATE KEY----- [REDACTED]`) and never include body lines.
- **Credentialed URIs:** Mask only the password/userinfo portion (`postgres://user:[REDACTED]@host:5432/db`).
- **Surrounding line excerpt:** Truncate surrounding context to `<= 120` characters after redaction and apply redaction to every matched span on the line.

### 5.2 Initial MVP secret rule catalog (`v0.2`)

| Rule ID | Title | Severity | Confidence | Known False Positives / Notes |
|---|---|---:|---:|---|
| `SEC-AWS-001` | AWS Access Key ID | High | High | Documentation placeholders (`AKIAIOSFODNN7EXAMPLE`) |
| `SEC-AWS-002` | AWS Secret Access Key Assignment | Critical | Medium | Base64 fixtures assigned to `secret` keys |
| `SEC-GH-001` | GitHub Personal / Fine-Grained Token | High | High | Synthetic test fixtures matching `ghp_` / `github_pat_` |
| `SEC-KEY-001` | Private Key PEM Header | Critical | High | Public certs must NOT trigger; test/fixture keys in `testdata/` |
| `SEC-STRIPE-001` | Stripe Live Secret Key | Critical | High | Distinguish `sk_live_` from `sk_test_` (Info/Low) |
| `SEC-SLACK-001` | Slack Bot or Webhook Token | High | High | Example webhook URLs in markdown docs |
| `SEC-JWT-001` | Hardcoded Signed JWT Token | Medium | Medium | Sample JWTs in unit tests or OpenAPI docs |
| `SEC-URI-001` | Database URI with Embedded Password | High | Medium | Local docker-compose dev defaults (`postgres:postgres@localhost`) |
| `SEC-GENERIC-001` | High-Entropy Secret Assignment | Medium | Low | Minified hashes, SRI integrity digests, UUIDs |

### 5.3 YAML rule schema (`rules/*.yaml`)

```yaml
id: SEC-AWS-001
title: AWS Access Key ID
module: secrets
severity: high
confidence: high
description: Detects IAM access key identifiers matching the AKIA/ASIA prefix pattern.
remediation: Revoke and rotate the key in IAM and inject credentials via roles or environment variables.
pattern: '\b((?:AKIA|ASIA)[0-9A-Z]{16})\b'
redaction_mode: prefix_suffix # full | prefix_suffix | pem_header | uri_userinfo
file_types: ["*"]
references:
  - https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html
enabled_by_default: true
```

## 6. File scope and exclusions

Default exclusions should cover common generated or irrelevant directories, such as:
- `.git`
- `node_modules`
- `vendor`
- build and distribution output directories (`dist`, `build`, `bin`, `target`)
- common cache directories

The exact default list must be configurable and documented in [Configuration Schema](CONFIG-SCHEMA.md). Traversal must enforce:
- **Symlink containment:** Do not follow symlinks by default; record skipped symlinks as `SKIPPED_SYMLINK` diagnostics.
- **Binary guard:** Skip files containing null bytes (`0x00`) in the first `8 KiB`.
- **Size limit:** Skip files larger than `max_file_size_bytes` (`2 MiB` default).

## 7. Dependency Auditor policy

Implemented in `v0.4` (`internal/scanner/deps`, `rules/advisories.yaml`):
- Parse supported manifests and lockfiles (`go.mod`, `package-lock.json`, `requirements.txt`).
- Match package name and version against **OSV.dev** (`/v1/querybatch` + `/v1/vulns/{id}`) when online, or Sentinel's embedded offline snapshot (`rules/advisories.yaml`) when `--offline` is active.
- Identify advisory source, reference URL, fixed version, and data freshness UTC timestamp.
- Distinguish vulnerable, not known vulnerable (`ADVISORY_CHECK_COMPLETE`), and unavailable advisory data (`ADVISORY_DATA_UNAVAILABLE`).
- Do not silently update dependencies.
- Make network access explicit and support `--offline` mode.

## 8. Configuration Auditor policy

Implemented in `v0.3` (`rules/config.yaml`, `internal/scanner/configaudit`):
- Inspect supported local configuration formats (`Dockerfile`, `compose.yaml`, `docker-compose.yml`, `.env*`, `.yaml`, `.yml`, `.json`, `.toml`, `.conf`, `.ini`).
- Report only documented checks with explicit remediation and context-dependent explanations.
- Never print unrelated environment variable values.
- Do not change configuration automatically.

### 8.1 Published configuration audit rules (`v0.3`)

| Rule ID | Title | Severity | Confidence | Scope & Documented Limitations |
|---|---|---:|---:|---|
| `CFG-DOCKER-001` | Container Configured to Run as Root | High | High | Flags `USER root` only when not followed by a non-root `USER` in the same Dockerfile |
| `CFG-DOCKER-002` | Unpinned Latest Base Image Tag | Medium | Medium | Flags `:latest` in `FROM`; untagged images (implicit latest) are not flagged to reduce noise |
| `CFG-COMPOSE-001` | Privileged Container Enabled | Critical | High | Flags `privileged: true` in Compose files |
| `CFG-COMPOSE-002` | Docker Daemon Socket Mounted | High | High | Flags `/var/run/docker.sock` mounts in Compose files |
| `CFG-COMPOSE-003` | Host Network Mode Enabled | Medium | Medium | Flags `network_mode: host` in Compose files |
| `CFG-APP-001` | TLS Certificate Verification Disabled | High | High | Flags `insecure_skip_verify`, `tls_verify: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0` |
| `CFG-APP-002` | Permissive Wildcard CORS Origin | Medium | Medium | Flags explicit wildcard CORS keys; context depends on endpoint auth and credentials |
| `CFG-APP-003` | Debug Mode Enabled in Production Config | Medium | Low | Scoped to paths containing `prod`; requires review of deployment overrides |

## 9. Code Security Analyzer policy

When implemented (`v0.6` / `v1.5`):
- Use documented rules and test fixtures.
- Describe matches as potential risky patterns unless confirmed by stronger analysis.
- Avoid claims that simple pattern matching proves exploitability.
- Include language and framework scope for each rule.

## 10. Domain, Payload & Threat-Intel Inspector policy (`v0.5` → `v1.5.3`)

- Perform strictly passive, non-intrusive checks (`lexical`, `dns` with `www.` apex fallback, `rdap`, `tls`, `http`, `tech`, and `threatintel` via keyless Cloudflare Security DoH `1.1.1.2` + optional `DVS_URLHAUS_AUTH_KEY`).
- Inspect bounded HTTP responses (`<= 256 KiB`) passively without executing JavaScript or binaries to detect malicious indicators:
  - `DOM-INTEL-001` (Domain blocked/sinkholed by Threat-Intel malware/phishing DNS or IOC feed)
  - `DOM-HTTP-EXECUTABLE-PAYLOAD` (Executable dropper MIME or `.exe`/`.msi`/`.ps1`/`.vbs`/`.apk`/`.hta` download)
  - `DOM-HTTP-HIDDEN-IFRAME` (Zero-dimension/hidden external third-party `<iframe>`)
  - `DOM-HTTP-CREDENTIAL-EXFIL` (Password form posting credentials to an external host)
  - `DOM-HTTP-OBFUSCATED-LOADER` (`eval(atob(...))` / `unescape` loader or external meta-refresh redirect)
  - `DOM-HTTP-CRYPTOMINER` (Known browser cryptojacking script markers)
- Enforce SSRF protections blocking redirects or resolutions to loopback, private RFC1918, or cloud-metadata (`169.254.169.254`) IP addresses by default.
- Present complete per-engine details, exact valid evidence, and actionable remediation alongside honest verdicts (`SAFE`, `CAUTION`, `RISKY`).
- Support `--offline` mode for zero-network lexical/homograph/typosquatting analysis.

## 11. False-positive management

- Include confidence and evidence.
- Allow narrowly scoped suppressions with a mandatory `reason` in `.dvs.yaml` allowlists (`allowlist.paths` / `allowlist.rules`).
- Support explicit inline suppressions (`# dvs:ignore <rule_id> reason="..."`) where `reason` is non-empty; log active suppressions in scan diagnostics when `--verbose` is enabled.
- Do not silently suppress findings.
- Test each rule against positive, negative, and false-positive fixtures.
- Track known false-positive cases in rule documentation.

## 12. Reporting and privacy

- Redact secrets before display, logging, persistence, or export.
- Avoid collecting telemetry by default.
- Keep scan history local and optional.
- Do not upload project contents.
- Explain any network requests and support explicit `--offline` flags.

## 13. Safe-use boundary

Use Sentinel only against local files and systems you own or are explicitly authorized to assess. The product must not add features for credential use, unauthorized access, stealth, evasion, persistence, exploitation, or disruption.
