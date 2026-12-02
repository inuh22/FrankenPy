# Dependabot for Python Repos — Config, Cooldowns, and Trust Model

> Adapted from `paldom_python-skills/skills/python-supply-chain/references/dependabot.md` (MIT License, Copyright Paldom).

## Full Annotated Config

```yaml
# .github/dependabot.yml
version: 2
updates:
  - package-ecosystem: "uv"          # projects with uv.lock
    directory: "/"
    schedule:
      interval: "weekly"
      day: "monday"
      time: "06:00"
      timezone: "Etc/UTC"
    open-pull-requests-limit: 10
    cooldown:
      default-days: 7
      semver-major-days: 14
      semver-minor-days: 7
      semver-patch-days: 3
    groups:
      python-minor-patch:
        update-types: ["minor", "patch"]
    labels: ["dependencies"]

  - package-ecosystem: "github-actions"
    directory: "/"
    schedule:
      interval: "weekly"
    cooldown:
      default-days: 7
    groups:
      actions:
        patterns: ["*"]
        update-types: ["minor", "patch"]

  # For containerized web applications with a Dockerfile at repo root:
  - package-ecosystem: "docker"
    directory: "/"
    schedule:
      interval: "weekly"
    cooldown:
      default-days: 7
    groups:
      docker-images:
        patterns: ["*"]
        update-types: ["minor", "patch"]
    labels: ["dependencies", "docker"]
```

Enable alerts and security updates via repo settings or CLI:

```bash
gh api -X PUT "repos/{owner}/{repo}/vulnerability-alerts"
gh api -X PUT "repos/{owner}/{repo}/automated-security-fixes"
```

## Ecosystem Choice: `uv` vs `pip`

- `package-ecosystem: "uv"` — projects with `uv.lock`; updates both `uv.lock` and `pyproject.toml` constraints.
- `package-ecosystem: "pip"` — `requirements*.txt`, `pip-tools`, Pipenv, and Poetry projects.

## Cooldown Semantics & Known Caveats

- `cooldown` delays adoption of freshly published versions during the window in which account-takeover and typosquat releases are typically detected and yanked.
- **Security-advisory updates bypass cooldown automatically**, unlike package-manager freshness windows (`exclude-newer`), which also delay security fixes.
- **Caveat 1 — Latest-release-only evaluation**: Dependabot has historically evaluated only the latest release; if it falls inside the cooldown window, no PR is opened for an older eligible version (`dependabot-core` #14234). Watch for dependencies remaining stale across multiple green runs.
- **Caveat 2 — Direct vs transitive**: Assume cooldown protects direct dependencies reliably; rely on lockfile auditing (`pip-audit` / `osv-scanner`) and `[tool.uv] exclude-newer` for transitive coverage.

## Noise Tuning & Auto-Merge Policy

1. Group `minor` + `patch` updates; keep `major` updates separate.
2. Run weekly rather than daily.
3. **Never auto-merge bot PRs on green CI by default**: supply-chain incidents have repeatedly demonstrated that automated bot PRs propagate compromised packages faster than human review. Treat bot PRs as normal PRs requiring CI + human review.

## Renovate Alternative

Pick Renovate if you need monorepo presets, per-package `packageRules`, or `lockFileMaintenance`. Never run both Dependabot and Renovate simultaneously.

**Renovate footgun**: Audit `pinDigest` settings — Renovate can silently advance a commit SHA under an unchanged semver tag unless explicitly restricted, undermining SHA-pinning enforced by [python-ci-github-actions](../../../07-tooling-and-packaging/python-ci-github-actions/SKILL.md).

## Interplay with `[tool.uv] exclude-newer`

- `[tool.uv] exclude-newer` guards local developer and agent-triggered `uv lock` / `uv sync --upgrade` runs (which Dependabot cannot see).
- Combine a short `exclude-newer` window (3–7 days) with Dependabot `cooldown` (advisories bypass cooldown).

## SHA-Pinned Action Alert Gap

Dependabot *alerts* historically fire only on semver-tagged actions, not 40-char commit SHAs. Keep the `github-actions` entry in `dependabot.yml` so version *updates* still open PRs advancing pinned SHAs (with updated `# vX.Y.Z` comments).
