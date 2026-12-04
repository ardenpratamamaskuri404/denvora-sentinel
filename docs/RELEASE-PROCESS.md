# Release Process & Branching Strategy

**Product:** Denvora Sentinel (`dvs`)  
**License:** Apache License 2.0  
**Versioning:** [Semantic Versioning 2.0.0](https://semver.org/)

---

## 1. Branching Model

All work follows strict branch separation—**never develop or commit directly on `main`**:

| Branch Pattern | Purpose | Merge Target |
|---|---|---|
| `main` | Protected, always-releasable baseline. Accepts **Pull Requests only**. | — |
| `feat/<topic>` | New features or milestone implementations (e.g., `feat/phase-0-foundation`, `feat/secret-scanner`). | `main` via PR |
| `fix/<topic>` | Bug fixes and regression tests. | `main` via PR |
| `security/<topic>` | Hardening, redaction fixes, dependency/vulnerability patches. | `main` via PR |
| `docs/<topic>` | Specification, Wiki, or README updates. | `main` via PR |
| `chore/<topic>` | CI, tooling, build config, or release-engineering maintenance. | `main` via PR |
| `release/vX.Y` | Release stabilization & RC verification branch (cut from `main` when preparing `v0.1`, `v0.2`, ..., `v1.0`). | `main` via PR + Git Tag |

### Commit Discipline
- Every file creation, edit, fix, or refactor must be committed promptly in small, atomic commits.
- Use clear English Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`, `test:`, `refactor:`, `security:`).

---

## 2. Phased Release Cadence

Releases progress sequentially through the milestones defined in [ROADMAP.md](ROADMAP.md) and tracked in the [GitHub Release Roadmap Project](https://github.com/users/ardenpratamamaskuri404/projects/2):

1. **Phase 0 (`v0.0.x` internal):** Specs freeze, `go.mod`, `cmd/dvs/main.go`, `dvs version`, `.dvs.yaml` loader, cross-platform CI.
2. **v0.1.0:** Cobra CLI shell + responsive Bubble Tea TUI shell over shared `internal/app` interfaces.
3. **v0.2.0:** Secret Scanner MVP (`RE2`, redaction pipeline, JSON v1, fixture suite).
4. **v0.3.0:** Configuration Auditor (`dvs audit-config`).
5. **v0.4.0:** Dependency Auditor (`dvs deps`, explicit `--offline` vs OSV lookup).
6. **v0.5.0:** Domain & URL Safety Multi-Engine Inspector (`dvs domain`, `dvs url`).
7. **v0.6.0:** Code Security Analyzer & Git History Scanner (`dvs git-history`).
8. **v0.7.0:** Pure-Go SQLite history, HTML/SARIF 2.1.0 export, `--fail-on`, `dvs history clear`, `dvs init`.
9. **v0.8.0-rc.1:** Release Candidate QA, large-repo benchmarks, multi-size TUI verification, threat model review.
10. **v1.0.0:** Stable Core Release.
11. **v1.5.0 → v3.0.0:** Deep AppSec/SBOM (`v1.5`), IaC/Container/Cloud CSPM (`v2.0`), Host Hardening/YARA/Log Forensics (`v2.5`), Plugin SDK & Compliance Mapping (`v3.0`).

---

## 3. Release Stabilization Workflow (`release/vX.Y`)

When a milestone's features are merged to `main` and ready for release:

1. **Cut release branch from `main`:**
   ```bash
   git checkout main && git pull origin main
   git checkout -b release/v0.1
   ```
2. **Stabilization & verification (no new features on release branch):**
   - Update `CHANGELOG.md` (move `[Unreleased]` items under `[vX.Y.Z] - YYYY-MM-DD`).
   - Bump `schema_version` or rule-set version metadata if applicable.
   - Verify cross-platform builds (`windows/amd64`, `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`).
   - Run full test suite (`go test -race ./...`), `go vet ./...`, `golangci-lint`, and `govulncheck ./...`.
   - Audit Apache-2.0 `LICENSE`, `NOTICE`, and third-party dependency license compatibility.
3. **Open Pull Request `release/vX.Y` → `main`:**
   - Review diff, ensure all CI checks pass, and merge via PR.
4. **Tag & Publish with SLSA Provenance on GitHub Releases:**
   - Tag the merged `main` commit (`git tag -a vX.Y.Z -m "Release vX.Y.Z"`). Release tags matching `refs/tags/v*` are protected against deletion and force-updates via repository ruleset.
   - `.github/workflows/release.yml` validates that the tagged commit is an ancestor of `origin/main`, performs deterministic builds (`SOURCE_DATE_EPOCH`, `-trimpath -buildvcs=false`), generates CycloneDX/SPDX SBOMs + `SHA256SUMS`, signs SLSA build provenance attestations (`actions/attest-build-provenance`) for all archives and `ghcr.io` container digests, and publishes the release.

---

## 4. Apache License 2.0 Compliance

- Every repository release must retain `LICENSE` (Apache-2.0) and `NOTICE`.
- New Go source files should include a concise SPDX header:
  ```go
  // Copyright 2026 Denvora
  // SPDX-License-Identifier: Apache-2.0
  ```
- Before introducing any third-party Go dependency, verify its license is compatible with Apache License 2.0 (e.g., MIT, BSD-2/3-Clause, Apache-2.0, ISC; avoid GPL/AGPL copyleft dependencies in the core binary).
