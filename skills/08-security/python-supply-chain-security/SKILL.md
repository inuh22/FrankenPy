---
name: python-supply-chain-security
description: Hardens a Python repository's dependency and software supply chain against OWASP Top 10:2025 (A03) and NIST SSDF v1.1. Covers committed lockfiles (uv.lock / PEP 751 pylock.toml), Dependabot cooldowns and minor/patch grouping, uv exclude-newer freshness windows, pinned pip-audit via uv export, GitHub secret scanning and push protection, CI gitleaks backstops, CodeQL, CODEOWNERS protecting automation and agent configs, SBOMs (SPDX/CycloneDX), PEP 740 attestations, and typosquat/slopsquat defense. Use when auditing dependencies, hardening supply chain posture, or preventing malicious package/workflow adoption.
metadata:
  category: 08-security
  python_baseline: ">=3.11"
  standards:
    - OWASP Top 10:2025 (A03)
    - NIST SP 800-218 SSDF v1.1 (PS.3, PW.4)
    - PyPA PEP 740 & PEP 751
---

# Python Supply-Chain Security

Layered software supply-chain controls for Python repositories. Designed around
modern attack patterns (compromised fresh releases, mutable action tags,
malicious dependency-bot auto-merges, and typosquatted/slopsquatted packages):
no single layer is sufficient, and bot PRs require the same verification as
human PRs.

Read [`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) for shared operating rules.

## When NOT to Use

- **PR lint/type/test CI quality gates, rulesets, or merge queues** — see
  [`python-ci-github-actions`](../../07-tooling-and-packaging/python-ci-github-actions/SKILL.md).
- **Web Dockerfiles, Gunicorn/Uvicorn/Nginx & container CD** — see
  [`python-web-deployment`](../../07-tooling-and-packaging/python-web-deployment/SKILL.md).
- **Tag-triggered PyPI publishing & OIDC Trusted Publishers** — see
  [`python-release-pipeline`](../../../extensions/python-release-pipeline/SKILL.md).
- **Local pre-commit hook wiring** — see
  [`python-lint-and-precommit`](../../07-tooling-and-packaging/python-lint-and-precommit/SKILL.md).
- **Runtime secret storage (`SecretStr`, Vault/AWS OIDC)** — see
  [`python-secrets-and-config-security`](../python-secrets-and-config-security/SKILL.md).

## 1. Audit Current Posture First (Read-Only)

Run the bundled read-only helper script (offline by default; `--github` opts
into read-only `gh api` GET queries):

```bash
python3 scripts/check_supply_chain.py --root .
python3 scripts/check_supply_chain.py --root . --github   # opt-in read-only gh API checks
```

Fix every `FAIL`, triage `WARN` items as backlog, and never duplicate an
existing control — tune it instead.

## 2. Committed Lockfiles & Freshness Windows

- Commit `uv.lock` (preferred) or PEP 751 `pylock.toml` (or hash-pinned
  `requirements.txt` via `--generate-hashes`). Auditing an unpinned dependency
  set audits a guess.
- Configure a resolver-level freshness window in `pyproject.toml`:
  ```toml
  [tool.uv]
  exclude-newer = "7 days"   # or >= "3 days" minimum; aligns with Dependabot cooldown
  ```
- **Why run both `exclude-newer` and Dependabot cooldown:** `exclude-newer`
  protects local/CI `uv lock` runs against newly uploaded malware, while
  Dependabot cooldown (`default-days: 7`) automatically bypasses the delay for
  security-advisory patches.

## 3. Dependabot Configuration (Cooldown + Grouping + CodeQL Bundle)

Write `.github/dependabot.yml`:

```yaml
version: 2
updates:
  - package-ecosystem: "uv"
    directory: "/"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 10
    cooldown:
      default-days: 7
    groups:
      python-minor-patch:
        update-types: ["minor", "patch"]
  - package-ecosystem: "github-actions"
    directory: "/"
    schedule:
      interval: "weekly"
    cooldown:
      default-days: 7
    groups:
      codeql:
        patterns: ["github/codeql-action/*"]
  # Include when shipping containerized web services:
  - package-ecosystem: "docker"
    directory: "/"
    schedule:
      interval: "weekly"
    cooldown:
      default-days: 7
```

- **Containerized web apps:** Pin Dockerfile `FROM` base images by immutable
  `@sha256:...` digest, scan built images in CI with **Trivy** or **Grype**
  (failing on `HIGH`/`CRITICAL` with fixed versions), and attach OCI build
  provenance via `actions/attest` (see
  [references/scanning-sbom-and-provenance.md](references/scanning-sbom-and-provenance.md)).

- **Never blanket auto-merge bot PRs** — require CI plus human review.
- Keep major version bumps ungrouped for individual review.
- **Known caveat (defense in depth):** Dependabot cooldown may not cover all
  transitive updates in every ecosystem; the lockfile `pip-audit` gate below is
  the control that verifies every transitive dependency.

## 4. Lockfile Vulnerability Auditing (`pip-audit`)

Always use **`pip-audit`** (hyphenated standalone PyPA CLI — `pip` has no
built-in `audit` subcommand) against the exported pinned lockfile with a
pinned tool version:

```bash
tmp_req="$(mktemp)"
trap 'rm -f -- "$tmp_req"' EXIT
uv export --locked --format requirements-txt --no-emit-project -o "$tmp_req"
uvx --from 'pip-audit==2.10.1' pip-audit -r "$tmp_req" --no-deps
```

*(Substitute the current verified `pip-audit` version on PyPI — never run
unpinned `uvx pip-audit`, and never run bare `uvx pip-audit` without `-r`, which
audits pip-audit's own ephemeral venv instead of your project!)*

- Avoid `pip-audit --fix` in automation — it mutates the local environment
  without updating `uv.lock`. Upgrade deliberately via `uv lock --upgrade-package <pkg>`.

## 5. Secret Scanning, Push Protection, CodeQL & CODEOWNERS

1. **GitHub Secret Scanning + Push Protection:** Enable both in repo settings
   (free for public repos; GitHub Secret Protection license for private repos),
   backed by a CI `gitleaks` / `TruffleHog` workflow to catch `--no-verify`
   bypasses.
2. **CodeQL:** Enable GitHub Code Scanning default setup for pure-Python repos
   (or advanced workflow with `language: actions` to scan workflow files).
3. **`.github/CODEOWNERS` (LAST matching rule wins!):** Place catch-all `*`
   first and protect automation & agent-config paths after it:
   ```text
   *                      @OWNER/maintainers
   /.github/              @OWNER/platform-security
   /.github/CODEOWNERS    @OWNER/platform-security
   /AGENTS.md             @OWNER/platform-security
   /CLAUDE.md             @OWNER/platform-security
   /.claude/              @OWNER/platform-security
   ```
   *(Enforced only when "Require review from Code Owners" is enabled in branch
   rulesets — see [`python-ci-github-actions`](../../07-tooling-and-packaging/python-ci-github-actions/SKILL.md).)*

## 6. SBOMs, Provenance Attestations & Package Vetting

- **Repo SPDX SBOM:** `gh api "repos/{owner}/{repo}/dependency-graph/sbom" --jq .sbom > sbom.spdx.json`
- **Build-time CycloneDX SBOM (pinned):**
  ```bash
  tmp_sbom="$(mktemp)"
  trap 'rm -f -- "$tmp_sbom"' EXIT
  uv export --locked --format requirements-txt --no-emit-project -o "$tmp_sbom"
  uvx --from 'cyclonedx-bom==7.3.1' cyclonedx-py requirements "$tmp_sbom" -o sbom.cdx.json
  ```
- **Honest limit of attestations (PEP 740 / SLSA):** Attestations prove *where*
  and *how* an artifact was built, not that the code is benign; consumers must
  actively verify (`gh attestation verify dist/*.whl --repo OWNER/REPO`).
- **Installing a Python package executes code** (build hooks & import-time code).
  Never install an unvetted package just to inspect it — inspect it on
  `https://inspector.pypi.io` first, and verify exact spelling/ownership to
  block typosquats and LLM-hallucinated package names (**slopsquatting**).

## Anti-Patterns (Never Ship)

- **BAD — Bare `uvx pip-audit` without `-r`:** Audits the wrong environment and reports false clean.
- **BAD — `pip audit` (space):** Invalid command; `pip` has no `audit` subcommand.
- **BAD — Trailing `*` rule in `CODEOWNERS`:** Silently overrides every security-owner rule above it.
- **BAD — Auto-merging Dependabot PRs without human review or gating CI on heuristic OpenSSF Scorecard scores.**

## References & Helper Script

- [references/dependabot-and-cooldowns.md](references/dependabot-and-cooldowns.md)
- [references/scanning-sbom-and-provenance.md](references/scanning-sbom-and-provenance.md)
- [`scripts/check_supply_chain.py`](scripts/check_supply_chain.py) — Read-only posture audit (offline by default; `--github` runs read-only `gh api` GET queries; exits `0` pass, `1` fail, `2` usage/env error).

---

*License & Provenance: Distributed under the MIT License
([`LICENSES/MIT.txt`](../../../LICENSES/MIT.txt)). Consolidated from
`paldom/python-skills` (`python-supply-chain` + `scripts/check_supply_chain.py`,
MIT, Copyright (c) 2026 Paldom); conceptual lineage noted for
`tiran/agent-skills` (`secure-python-release-pipeline` CodeQL grouping &
cooldown guidance, Apache-2.0, Christian Heimes) and `minhhh/agent-skills`
(`python-security-audit`, Apache-2.0, Copyright 2026 Mark Proctor;
independently authored with zero retained Apache-2.0 expression). FrankenPy
changes: aligned cooldown guidance, added PEP 751 `pylock.toml` support and
repo-slug validation in `check_supply_chain.py`, and mapped to OWASP A03:2025 &
NIST SSDF v1.1. See [`../../../SOURCES.md`](../../../SOURCES.md) and
[`../../../NOTICE`](../../../NOTICE).*
