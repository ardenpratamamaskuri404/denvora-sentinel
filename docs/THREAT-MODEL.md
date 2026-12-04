# Threat Model & Security Controls

**Product:** Denvora Sentinel (`dvs`)  
**Status:** Verified release & supply-chain security baseline (`v1.5.3` SLSA provenance, reproducible builds & Threat-Intel/payload hardening)

---

## 1. Security Objectives

Because Denvora Sentinel inspects untrusted local repositories—often containing sensitive credentials, malformed files, or adversarial filenames—Sentinel itself must be hardened against:
1. Leaking discovered secrets into terminals, logs, SQLite history, or reports.
2. Resource exhaustion (ReDoS, memory spikes, infinite symlink loops).
3. Filesystem traversal outside the intended scan directory.
4. Terminal escape-sequence injection or HTML XSS in exported reports.
5. Supply-chain compromise of the `dvs` binary or its Go dependencies.

---

## 2. Trust Boundaries

| Boundary | Input / Data | Trust Level |
|---|---|---|
| **Scanned Repository Files** | File paths, symlinks, file contents, `.dvsignore`, inline `# dvs:ignore` | **Untrusted** |
| **User / CI CLI Input** | Flags, target paths, `.dvs.yaml` | **Semi-trusted** (validate strictly; fail fast with exit `2`) |
| **OSV / Advisory API (`v0.4+`)** | Remote JSON vulnerability feeds (only when online mode is active) | **Untrusted** (strict schema validation + TLS + timeouts) |
| **Domain / URL Safety Target (`v0.5+`)** | User-supplied domain/URL, DNS/RDAP/TLS/HTTP responses, redirects | **Untrusted** (SSRF private-IP block, no JS/payload execution, response size cap) |
| **Local SQLite History (`v0.6+`)** | Sanitized scan metadata and redacted findings | **Protected local user data** (restrictive file permissions `0600`) |

---

## 3. Threats & Mandatory Mitigations

| ID | Threat | Mitigation | Target Phase |
|---|---|---|---|
| **TM-01** | **Secret exposure in output, logs, or DB:** Raw secret leaks into stdout, JSON, HTML, SARIF, error messages, or SQLite. | Redact matched values *before* `Finding` creation ([SECURITY-RULES.md](SECURITY-RULES.md#51-standard-redaction-specification)). `Finding.ID` uses truncated SHA-256 without raw secret bytes. Regression tests assert raw fixtures never appear in any output sink. | `v0.2` / `v0.6` |
| **TM-02** | **Regular Expression Denial of Service (ReDoS):** Pathological input stalls scanning on complex regex patterns. | Exclusively use Go stdlib `regexp` (`RE2`), which guarantees linear $O(n)$ matching time with zero backtracking. Validate YAML rules at load time. | `v0.2` |
| **TM-03** | **Symlink escape or directory loop:** Malicious repository symlinks point to `/etc/passwd`, `~/.ssh`, or cyclic directories. | Canonicalize target root with `filepath.EvalSymlinks`; never follow symlinks by default (`SKIPPED_SYMLINK` diagnostic). Even if opt-in is ever added, reject targets resolving outside the root prefix. | `v0.2` |
| **TM-04** | **Memory exhaustion via giant or binary files:** Multi-gigabyte blobs or minified assets crash `dvs`. | Check file size prior to reading (`max_file_size_bytes` default `2 MiB`); sniff first `8 KiB` for null bytes (`0x00`) to skip binaries (`SKIPPED_BINARY`). | `v0.2` |
| **TM-05** | **Terminal ANSI escape injection:** Crafted filenames or matched lines inject terminal control sequences (`\x1b[...]`). | Strip/escape non-printable ASCII control characters (`< 0x20`, `0x7f`) from untrusted file paths and redacted excerpts before CLI/TUI rendering. | `v0.1` / `v0.2` |
| **TM-06** | **HTML report XSS (`v0.7`):** Malicious path names or descriptions execute JavaScript in exported HTML reports. | Use Go `html/template` strict contextual auto-escaping, zero external script CDNs, and a restrictive Content-Security-Policy meta tag (`script-src 'none'`). | `v0.7` (Verified `v0.8`) |
| **TM-07** | **SQLite history data exposure (`v0.7`):** Local history file readable by other local users on shared hosts. | Create SQLite directory (`0700`) and database file (`0600`), store only sanitized data, and support `--no-history` plus `dvs history clear --yes`. | `v0.7` (Verified `v0.8`) |
| **TM-08** | **Dependency / CI workflow drift:** Vulnerable Go dependencies or tampered third-party GitHub Actions. | Enable Dependabot, run `govulncheck` + `golangci-lint` + `CodeQL` in CI on every PR, pin all third-party GitHub Actions to immutable 40-char commit SHAs (`persist-credentials: false`), pin `Dockerfile` base images to SHA-256 digests, and audit dependency licenses in `NOTICE`. | `Phase 0` → `v1.5.2` |
| **TM-09** | **SSRF & malicious redirect / payload hazard (`v0.5`):** Crafted URL redirects `dvs url` to localhost/private/metadata IPs or returns huge/malicious bodies. | Custom `net.Dialer` control function rejecting loopback, private (`RFC1918`), CGNAT (`100.64.0.0/10`), link-local (`169.254.0.0/16`), and multicast IPs; limit redirects (max 5 hops); cap header/HTML metadata reads (`<= 256 KiB`); zero JS execution. | `v0.5` (Verified `v0.8`) |
| **TM-10** | **Tampered / Trojanized prebuilt binary, Docker image, or update hijacking:** Attacker compromises a release account or swaps binaries/checksums after source review. | Automated GitHub Actions release builds only on immutable protected tags (`refs/tags/v*`) whose commit is a verified ancestor of `main`; deterministic builds (`SOURCE_DATE_EPOCH`, `-trimpath -buildvcs=false`, normalized `tar`/`zip` metadata); **SLSA Build Provenance Attestation** (`actions/attest-build-provenance` via Sigstore OIDC) for every archive, SBOM, and `ghcr.io` container digest; `dvs update` strictly enforces `https://` + official GitHub origin hosts + `SHA256SUMS` verification prior to swap. | `v1.5.2` |

---

## 4. Reporting Security Issues

If you discover a flaw in any mitigation above, never disclose it in a public issue—report it via [GitHub Private Vulnerability Reporting](https://github.com/ardenpratamamaskuri404/denvora-sentinel/security/advisories/new) per [SECURITY.md](../SECURITY.md).
