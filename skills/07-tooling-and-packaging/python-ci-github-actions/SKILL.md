---
name: python-ci-github-actions
description: >-
  Authoring hardened GitHub Actions quality-gate workflows for Python repos:
  lint/type/test jobs across quoted Python matrices (3.11-3.15), uv sync
  --locked caching, cross-leg branch coverage combining, all-checks-passed
  aggregator (if: always()), branch rulesets and merge queues, 40-char SHA
  action pinning, permissions: {}, persist-credentials: false, and zizmor/actionlint.
  Use when creating or hardening .github/workflows/ci.yml or rulesets.
---

# Python CI on GitHub Actions (Hardened)

Build fast, tamper-resistant GitHub Actions CI pipelines for Python **3.11–3.15**
repositories. Read [`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) first.

**Boundaries:** Tag-triggered PyPI releases live in
[python-release-pipeline](../python-release-pipeline/SKILL.md); Dependabot,
CodeQL, and SBOM posture in
[python-supply-chain-security](../../08-security/python-supply-chain-security/SKILL.md).
*(Note: GitLab CI is outside current FrankenPy scope; keep pipeline logic in
standard `uv run` commands so future CI providers remain easy to add.)*

## 1. Non-Negotiable Workflow Security Rules

1. **Deny-all top-level permissions:** Set `permissions: {}` at workflow top
   level and grant minimal per-job permissions (`contents: read`).
2. **Pin EVERY third-party action to a full 40-char commit SHA** with a trailing
   `# vX.Y.Z` comment — mutable tags (`@v4`) have been hijacked in real attacks.
3. **Set `persist-credentials: false`** on `actions/checkout` unless a job
   explicitly pushes git refs.
4. **Never interpolate untrusted `${{ github.event.* }}` into `run:` scripts:**
   Bind via `env:` and double-quote `"$VAR"`.
5. **Avoid `pull_request_target`:** Never check out or execute fork PR code
   under `pull_request_target` (exposes base-repo secrets and write tokens).
6. **Audit workflows automatically:** Run `zizmor` + `actionlint` plus the
   bundled read-only hygiene checker:
   ```bash
   python3 scripts/check_workflows.py --repo . --strict
   ```

## 2. Reliable Matrix, Coverage & Aggregator Architecture

- **Always quote Python version strings:** `['3.11', '3.12', '3.13', '3.14', '3.15']`
  (unquoted `3.10` parses as float `3.1` in YAML).
- **Single `all-checks-passed` aggregator job:** Point branch rulesets at one
  stable aggregator job (`needs: [lint, typecheck, test]`) with
  **`if: always()`** that explicitly inspects `needs.*.result` and exits non-zero
  unless every required upstream job succeeded (a skipped required check counts
  as green on GitHub!).
- **Include `merge_group:` trigger** whenever GitHub merge queues are enabled.
- **Install reproducibly:** `uv sync --locked` (never mutating `uv.lock` in CI).

```yaml
name: ci
on:
  pull_request:
  push:
    branches: [main]
  merge_group:

permissions: {}

jobs:
  quality:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@<commit-sha>  # vX.Y.Z
        with:
          persist-credentials: false
      - uses: astral-sh/setup-uv@<commit-sha>  # vX.Y.Z
      - run: uv sync --locked
      - run: uv run ruff check .
      - run: uv run ruff format --check .
      - run: uv run mypy src tests

  test:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    strategy:
      fail-fast: false
      matrix:
        python-version: ['3.11', '3.12', '3.13', '3.14', '3.15']
    steps:
      - uses: actions/checkout@<commit-sha>  # vX.Y.Z
        with:
          persist-credentials: false
      - uses: astral-sh/setup-uv@<commit-sha>  # vX.Y.Z
        with:
          python-version: ${{ matrix.python-version }}
      - run: uv sync --locked
      - run: uv run coverage run -m pytest

  all-checks-passed:
    if: always()
    runs-on: ubuntu-latest
    needs: [quality, test]
    steps:
      - name: Verify required checks succeeded
        env:
          QUALITY_RESULT: ${{ needs.quality.result }}
          TEST_RESULT: ${{ needs.test.result }}
        run: |
          if [ "$QUALITY_RESULT" != "success" ] || [ "$TEST_RESULT" != "success" ]; then
            echo "Required checks failed: quality=$QUALITY_RESULT test=$TEST_RESULT"
            exit 1
          fi
```

## References & Helper Script

- [Complete CI Workflow Templates & Cross-Leg Coverage Combining](references/ci-workflow-templates.md)
- [Branch Rulesets, Merge Queues, Cache Trust Boundaries & `zizmor`](references/rulesets-and-hardening.md)
- Read-only auditor: [`scripts/check_workflows.py`](scripts/check_workflows.py)

---
_License & Provenance: Distributed under the MIT License ([LICENSES/MIT.txt](../../../LICENSES/MIT.txt)). Consolidated from `paldom_python-skills/python-ci` (MIT, Copyright Paldom; updated matrix to 3.11–3.15 and top-level `permissions: {}`) and `tiran_agent-skills/secure-python-release-pipeline` (Apache-2.0, Copyright Christian Heimes; conceptual lineage only). See [SOURCES.md](../../../SOURCES.md)._
