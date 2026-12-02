---
name: python-test-infrastructure
description: >-
  Setting up and hardening Python test infrastructure so green suites stay
  honest: single-source pyproject.toml config (pytest 8 ini_options vs pytest
  >= 9 native table), branch coverage with proven fail_under exit codes,
  Hypothesis property-based testing profiles, scoped mutmut mutation testing,
  multi-version matrices (3.11-3.15), and flaky-test triage/quarantine. Use
  when configuring pytest/coverage, Hypothesis, mutation testing, or tox/nox.
---

# Python Test Infrastructure & Coverage Hardening

Configure test runners, coverage gates, property tests, and mutation checks so
CI catches real regressions rather than giving false green signals. Read
[`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) first.

**Boundaries:** Writing individual unit/TDD tests lives in
[python-pytest-and-tdd](../python-pytest-and-tdd/SKILL.md); GitHub Actions CI
YAML in
[python-ci-github-actions](../../07-tooling-and-packaging/python-ci-github-actions/SKILL.md);
security scanning/fuzzing in
[python-security-testing-and-review](../../08-security/python-security-testing-and-review/SKILL.md).

## 1. Single-Source `pyproject.toml` Config (Avoiding Silent Precedence Traps)

Pytest stops at the **first** config file it finds (`pytest.toml` / `.pytest.toml`
outrank `pytest.ini`, which outranks `pyproject.toml`). Never split pytest or
coverage config across multiple files — audit existing repos first with:

```bash
python3 scripts/check_test_config.py --root .
```

- **Pytest 8 vs Pytest ≥ 9:** `[tool.pytest]` native TOML tables are **silently
  ignored** by pytest < 9.0. Keep `[tool.pytest.ini_options]` if supporting
  pytest 8, or pin `pytest>=9.0` before switching to `[tool.pytest]`. Never
  define both tables at once.
- **Keep `--cov` out of `addopts`:** Baking `--cov` into default `addopts`
  breaks single-test debugging and slows local TDD; run coverage via an explicit
  command (`uv run pytest --cov`) or CI job.

```toml
[tool.pytest.ini_options]
testpaths = ["tests"]
addopts = ["-ra", "--strict-markers", "--strict-config"]
xfail_strict = true
filterwarnings = ["error"]
# FastAPI async suites:  asyncio_mode = "auto"  (requires pytest-asyncio)
# Django suites:         DJANGO_SETTINGS_MODULE = "config.settings.test"  (requires pytest-django)

[tool.coverage.run]
branch = true
source = ["app"]  # or ["src"] for libraries
omit = ["**/migrations/*"]
parallel = true
relative_files = true

[tool.coverage.report]
fail_under = 85
show_missing = true
skip_covered = false
```

## 2. Baseline Web-App Test Infrastructure vs. Optional Specialized Verification

### Baseline Web-App Infrastructure (Use by Default)

- **Branch coverage (`branch = true`) + proven gate:** Line coverage hides
  untested `else` / error branches. Omit auto-generated `**/migrations/*`, pick
  a realistic `fail_under` band (80–90%), and **prove it actually trips
  non-zero** when coverage drops.
- **Framework runners & real PostgreSQL parity:** Configure `pytest-asyncio`
  (`asyncio_mode = "auto"`) for FastAPI or `pytest-django`
  (`DJANGO_SETTINGS_MODULE`) for Django, and run DB integration tests against
  **real PostgreSQL** (via CI `services:` or test containers) rather than SQLite
  when using PostgreSQL features (JSONB, constraints, RLS, `select_for_update`).

### Optional Specialized Verification (Add Only When Justified)

- **Hypothesis property-based testing:** Valuable for parsers, serializers, URL
  sanitizers, and pricing/math invariants (define `ci`/`dev` profiles in
  `conftest.py` and freeze counterexamples into regression tests).
- **Scoped mutation testing (`mutmut`):** Target only high-risk business logic
  and security validators (authz, parsers, billing) — skip full-repo runs on
  ordinary CRUD web apps.
- **Multi-version matrices (`3.11`–`3.15`):** Required for **publishable
  libraries** via `uv run --python 3.1X pytest` (or `tox-uv`/`nox`); deployed
  web apps should test only their single pinned production Python version
  (`.python-version`). See
  [python-ci-github-actions](../../07-tooling-and-packaging/python-ci-github-actions/SKILL.md).

## 3. Flaky-Test Triage & Supply-Chain Integrity

- **Quarantine with expiry:** Never silently delete or indefinitely skip flaky
  tests. Classify root cause (timing/sleep, shared state, external network,
  non-deterministic ordering), tag with owner + issue + expiry date, and fix
  promptly.
- **Pin all test tools** (`pytest`, `coverage`, `hypothesis`, `mutmut`) in
  `[dependency-groups]` / `uv.lock` — never run unpinned `uvx`.
- **Guard against test-suite tampering:** Review `conftest.py` and test-config
  diffs carefully in PRs; CI branch protection is the authoritative gate.

## References & Helper Script

- [pytest & Coverage Configuration Deep Dive](references/pytest-and-coverage-config.md)
- [Hypothesis Profiles, Mutation Testing, Multi-Version & Flaky Triage](references/hypothesis-mutation-multiversion.md)
- Read-only auditor: [`scripts/check_test_config.py`](scripts/check_test_config.py)

---
_Provenance: Consolidated from `paldom_python-skills/python-testing` (MIT, Copyright Paldom) and `agent-skills-standard/quality-engineering-flaky-triage` (MIT). See [SOURCES.md](../../../SOURCES.md)._
