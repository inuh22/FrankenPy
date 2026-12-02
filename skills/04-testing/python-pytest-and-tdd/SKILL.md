---
name: python-pytest-and-tdd
description: >-
  Writing reliable, deterministic, high-signal Python tests with pytest and
  disciplined TDD: behavioral assertions, event/barrier synchronization (no
  sleep), strict xfail, tmp_path and monkeypatch isolation, Protocol boundary
  fakes, correct unittest.mock patch targeting, wire-format and API contract
  checks, RED-GREEN-REFACTOR discipline, and verification-before-completion.
  Use when writing or reviewing pytest tests, doing TDD, or fixing flaky tests.
---

# Python `pytest` & Disciplined TDD

Write fast, deterministic tests that verify real system behavior and API
contracts — never brittle private-method assertions or rubber-stamp checks.
Read [`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) first.

**Boundaries:** Repository test/coverage/Hypothesis/mutmut/tox configuration
lives in [python-test-infrastructure](../python-test-infrastructure/SKILL.md);
FastAPI app/lifespan patterns in
[fastapi-expert](../../02-architecture/fastapi-expert/SKILL.md);
Django/DRF patterns in
[django-expert](../../02-architecture/django-expert/SKILL.md);
SAST/DAST/security fuzzing in
[python-security-testing-and-review](../../08-security/python-security-testing-and-review/SKILL.md);
Temporal workflow replay testing in
[temporal-python-testing](../../../extensions/temporal-python-testing/SKILL.md).

## 1. Reliable `pytest` Design & Isolation Principles

- **Assert external behavior, not private internals:** Verify return values,
  persisted state, HTTP/CLI wire formats, and raised domain exceptions rather
  than private helper call sequences.
- **Avoid circular test expectations:** Do not compute expected test results by
  re-running the production formula under test; compare against concrete known
  inputs/outputs or mathematical invariants.
- **Eliminate timing races (no `sleep()`):** Never synchronize concurrent or
  async tests with `time.sleep()` or `asyncio.sleep()`; coordinate via
  `threading.Event`, `asyncio.Event`, `Barrier`, or injectable fake clocks.
- **Keep every test hermetically isolated:** Use pytest's `tmp_path` (never
  hardcoded `/tmp/` paths), `monkeypatch` (auto-restored on teardown), and
  function-scoped mutable fixtures so tests pass in any order.
- **Prefer `Protocol` fakes and patch where used:** Use small in-memory fakes
  at I/O seams instead of deep `MagicMock` chains; when patching is necessary,
  follow Python's `unittest.mock` rule and patch the symbol where it is looked
  up (`module_under_test.symbol`), not where it is defined.
- **Use strict `xfail` and specific exception checks:** Default to
  `@pytest.mark.xfail(strict=True, reason="...")` so unexpected passes surface
  immediately (the only exception is a time-boxed flaky-test quarantine using
  `strict=False` with owner + expiry; see `python-test-infrastructure`), and
  assert exact exception types with `pytest.raises(DomainError, match="...")`.
- **Parametrize boundary partitions cleanly:** Group edge cases (empty, min,
  max, invalid, cross-tenant) with `@pytest.mark.parametrize(..., ids=...)`.

## 2. Disciplined RED → GREEN → REFACTOR

- **RED (`expected_red` vs `invalid_red`):** Write a failing test first and
  confirm it fails **for the expected assertion reason** (`expected_red`), not
  because of a syntax error, `ImportError`, or broken fixture (`invalid_red`).
  If it passes immediately (`unexpected_green`), strengthen the test so it
  actually reproduces the missing behavior.
- **GREEN:** Implement the minimal clean production change to pass the test.
- **REFACTOR:** Clean up structure while keeping the suite green.
- **Verification before completion:** Never report a task complete without
  executing the actual `pytest` command after the final edit and observing zero
  failures.

## 3. Mandatory Security Regression Tests

Every new or modified trust boundary requires negative tests alongside the
happy path:
- Unauthenticated caller → `401`
- Cross-tenant / non-owner object access (BOLA) → `403` or `404`
- Disallowed extra fields / mass assignment (`is_admin=True`) → `422` or ignored
- Path traversal, open redirect, and SQL wildcard inputs rejected cleanly
- **Never commit real credentials** in test fixtures; use clearly synthetic
  placeholders (`"test-only-dummy-token"`) and `tmp_path`.

```python
import pytest


@pytest.mark.parametrize(
    ("role", "same_tenant", "owner_match", "expected_status"),
    [
        (None, False, False, 401),
        ("member", True, True, 200),
        ("member", True, False, 404),
        ("admin", True, False, 200),
        ("admin", False, False, 404),
    ],
    ids=[
        "unauthenticated-denied",
        "owner-allowed",
        "cross-user-denied",
        "same-tenant-admin-allowed",
        "cross-tenant-admin-denied",
    ],
)
def test_order_access_contract(
    api_client,
    role: str | None,
    same_tenant: bool,
    owner_match: bool,
    expected_status: int,
) -> None:
    headers = {} if role is None else api_client.auth_headers(
        role=role, same_tenant=same_tenant, is_owner=owner_match
    )
    resp = api_client.get("/api/v1/orders/ord_123", headers=headers)
    assert resp.status_code == expected_status
```

## References

- [pytest Design, Fixture Isolation & Mocking Boundaries](references/pytest-design-and-isolation.md)
- [Web API & Database Integration Testing (FastAPI, SQLAlchemy & `pytest-django`)](references/web-api-and-db-testing.md)
- [TDD Anti-Slop Rules, API Contract Testing & Test Documentation](references/tdd-and-api-contracts.md)

---
_Provenance: Consolidated from `agent-skills-standard/common-tdd`, `python-testing`, & `quality-engineering-api-testing` (MIT), `minhhh_agent-skills/gemini-superpowers` (`test-driven-development` & `verification-before-completion`, MIT, Copyright Barret Storck), official `pytest` documentation (`tmp_path`, `monkeypatch`, `parametrize`, `xfail`, `raises`, fixtures), and official Python `unittest.mock` documentation ("Where to patch"). See [SOURCES.md](../../../SOURCES.md)._
