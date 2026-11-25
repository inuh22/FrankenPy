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

[tool.coverage.run]
branch = true
source = ["src"]
parallel = true
relative_files = true

[tool.coverage.report]
fail_under = 85
show_missing = true
skip_covered = false
```

## 2. Honest Branch Coverage, Hypothesis & Mutation Testing

- **Branch coverage (`branch = true`) + proven gate:** Line coverage hides
  untested `else` / error branches. Pick a realistic `fail_under` band (80–90%)
  and **prove it actually trips non-zero** when coverage drops.
- **Hypothesis property-based testing:** Define `ci` (higher `max_examples`,
  `derandomize=True`) and `dev` profiles in `conftest.py`; persist `.hypothesis/`
  failing examples when appropriate or convert discovered counterexamples into
  explicit `@pytest.mark.parametrize` regression tests.
- **Scoped mutation testing (`mutmut`):** Run `mutmut` on high-risk business
  logic and security validators (authz, parsers, billing) to expose weak
  assertions and agent-gamed tests.
- **Multi-version testing (`3.11`–`3.15`):** Test across supported Python
  minors locally via `uv run --python 3.1X pytest` (or `tox-uv` / `nox`),
  matching the CI matrix in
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
