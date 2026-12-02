# Optional Specialized Verification: Hypothesis, Mutation Testing, Multi-Version Matrices & Flaky Triage

> **Proportionality note:** Hypothesis, `mutmut`, and `3.11–3.15` matrices are
> **optional specialized layers** — do not require them by default on ordinary
> single-runtime web apps. Apply Hypothesis and scoped `mutmut` selectively to
> high-risk parsers, validators, authz rules, and billing math; reserve
> multi-version Python matrices for publishable libraries.

## Hypothesis Profiles (`tests/conftest.py`)

```python
import os
from hypothesis import HealthCheck, settings

settings.register_profile("dev", max_examples=50)
settings.register_profile(
    "ci",
    max_examples=300,
    derandomize=True,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
settings.load_profile(os.getenv("HYPOTHESIS_PROFILE", "dev"))
```

Convert every real bug uncovered by Hypothesis into a permanent `@pytest.mark.parametrize` or `@example(...)` regression test.

## Scoped Mutation Testing (`mutmut`)

Full-repo mutation testing is slow; target high-value modules (authz checks, parsers, state machines, billing math):

```toml
# Requires mutmut >= 3.0 (Linux/macOS fork support; mutmut 2.x used comma-separated strings in setup.cfg)
[tool.mutmut]
paths_to_mutate = ["src/my_package/authz.py", "src/my_package/parsers.py"]
tests_dir = ["tests/"]
```

Triage surviving mutants into: (1) missing assertion (add a test), (2) dead code (delete it), or (3) genuinely equivalent mutant (document).

## Multi-Version Local Testing (`3.11`–`3.15`)

```bash
for py in 3.11 3.12 3.13 3.14 3.15; do
  uv run --python "$py" pytest
done
```

For matrix automation with isolated environments, use `tox-uv` or `nox` pinned in `[dependency-groups]`. Note Python 3.10 reached EOL in October 2026.

## Flaky-Test Triage & Quarantine Protocol

1. **Reproduce deterministically:** Run `pytest --count=20` (`pytest-repeat`) and `pytest --randomly-seed=...`.
2. **Classify root cause:** timing/sleep race, shared global/DB state, timezone/locale dependence, external network, or dict/set ordering.
3. **Quarantine with expiry (never silent delete):** Mark with `@pytest.mark.xfail(strict=False, reason="FLAKY #123 owner:@alice expires:2026-12-01")` only temporarily until the root cause is fixed.
