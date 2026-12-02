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
[python-release-pipeline](../../../extensions/python-release-pipeline/SKILL.md); Dependabot,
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

## 2. Single-Python Web App CI (Default) vs. Multi-Version Library Matrix

- **Deployed web apps (default):** Pin a single runtime version in
  `.python-version` (e.g., `'3.13'`), run real Postgres/Redis `services:` for
  integration tests, check migration drift (`alembic check` or
  `manage.py makemigrations --check --dry-run`), audit lockfile dependencies
  with `pip-audit`, enable `uv` caching (`enable-cache: true`), set
  `concurrency:` and `timeout-minutes: 15`, and run layout-agnostic `mypy .`.
- **Publishable libraries:** Add a quoted Python version matrix
  `['3.11', '3.12', '3.13', '3.14', '3.15']` (unquoted `3.10` parses as float
  `3.1` in YAML) with cross-leg coverage combining (see
  [references/ci-workflow-templates.md](references/ci-workflow-templates.md)).
- **Single `all-checks-passed` aggregator job:** Point branch rulesets at one
  stable aggregator job (`needs: [quality, test]`) with **`if: always()`** that
  explicitly inspects `needs.*.result` and exits non-zero unless every required
  upstream job succeeded (a skipped required check counts as green on GitHub!).
- **Include `merge_group:` trigger** whenever GitHub merge queues are enabled.
- **Install reproducibly:** `uv sync --locked` (never mutating `uv.lock` in CI).

```yaml
name: ci
on:
  pull_request:
  push:
    branches: [main]
  merge_group:

concurrency:
  group: ci-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}

permissions: {}

jobs:
  quality:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@<commit-sha>  # vX.Y.Z
        with:
          persist-credentials: false
      - uses: astral-sh/setup-uv@<commit-sha>  # vX.Y.Z
        with:
          enable-cache: true
      - run: uv sync --locked
      - run: uv run ruff check .
      - run: uv run ruff format --check .
      - run: uv run mypy .
      - name: Audit locked dependencies
        run: |
          req_file="$(mktemp)"
          trap 'rm -f "$req_file"' EXIT
          uv export --locked --no-dev --no-hashes -o "$req_file"
          uvx --from 'pip-audit==2.10.1' pip-audit -r "$req_file" --no-deps

  test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    permissions:
      contents: read
    services:
      postgres:
        image: postgres:16-alpine
        env:
          POSTGRES_USER: app
          POSTGRES_PASSWORD: test-only-ci-password
          POSTGRES_DB: app_test
        ports: ["5432:5432"]
        options: >-
          --health-cmd="pg_isready -U app -d app_test"
          --health-interval=5s --health-timeout=5s --health-retries=5
      redis:
        image: redis:7-alpine
        ports: ["6379:6379"]
        options: >-
          --health-cmd="redis-cli ping"
          --health-interval=5s --health-timeout=5s --health-retries=5
    steps:
      - uses: actions/checkout@<commit-sha>  # vX.Y.Z
        with:
          persist-credentials: false
      - uses: astral-sh/setup-uv@<commit-sha>  # vX.Y.Z
        with:
          enable-cache: true
      - run: uv sync --locked
      # Verify no unmigrated schema changes exist (Django: manage.py makemigrations --check --dry-run)
      - run: uv run alembic check
        env:
          DATABASE_URL: postgresql+psycopg://app:test-only-ci-password@127.0.0.1:5432/app_test
      - run: uv run coverage run -m pytest
        env:
          DATABASE_URL: postgresql+psycopg://app:test-only-ci-password@127.0.0.1:5432/app_test
          REDIS_URL: redis://127.0.0.1:6379/0

  all-checks-passed:
    if: always()
    runs-on: ubuntu-latest
    timeout-minutes: 5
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
