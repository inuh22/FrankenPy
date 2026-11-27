# Branch Rulesets, Merge Queues, Cache Trust Boundaries, and `zizmor`

## Branch Ruleset Baseline (GitHub `main`)

Enforce via GitHub Repository Rulesets (prefer rulesets over legacy branch protection):
- Require pull requests before merging (at least 1 approving review + dismiss stale approvals on new push).
- Require Code Owners review (`/.github/`, `/.claude/`, `/AGENTS.md`, `pyproject.toml`, `uv.lock`).
- Require status checks to pass: require the single `all-checks-passed` aggregator job (never individual matrix leg names that break when Python versions change).
- Enable `enforce_admins` (no silent admin bypasses) and block force pushes / branch deletion.
- Add tag-protection rulesets for `v*` tags so only maintainers/release automation can push release tags.

## GitHub Actions Cache & Fork Trust Boundaries

- **Never** use `pull_request_target` to check out and run fork code — fork PRs can exfiltrate secrets and poison the default-branch cache.
- Remember PR branches can read default-branch caches, while default-branch and release-tag builds must never consume untrusted PR caches. For tagged release builds, always disable caching (`enable-cache: false`, see [python-release-pipeline](../../../07-tooling-and-packaging/python-release-pipeline/SKILL.md)).

## Automated Workflow Auditing (`zizmor` & `actionlint`)

Run both locally and in CI before merging workflow changes:

```bash
uvx --from zizmor==1.16.3 zizmor .github/workflows/
actionlint
python3 scripts/check_workflows.py --repo . --strict
```
