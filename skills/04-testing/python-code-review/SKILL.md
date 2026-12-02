---
name: python-code-review
description: >-
  Conducting high-signal Python PR and diff reviews using an objective severity
  flow (CRITICAL / WARNING / NOTE), catching silent Python bug classes
  (mutable defaults, unawaited coroutines, bare except, type bypasses, N+1
  queries, missing boundary tests), and escalating security findings to
  Category 8. Use when reviewing Python PRs, diffs, or modules.
---

# Python Code Review

Deliver concise, actionable, high-signal Python reviews focused on real bugs,
security flaws, architectural drift, and missing boundary tests — never
formatting nits better automated by Ruff. Read
[`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) first.

**Boundaries:** Deep OWASP/ASVS security audits & SAST/DAST live in
[python-security-testing-and-review](../../08-security/python-security-testing-and-review/SKILL.md);
Ruff lint/formatting in
[python-lint-and-precommit](../../07-tooling-and-packaging/python-lint-and-precommit/SKILL.md).

## 1. Priority & Severity Flow

Evaluate every diff in strict priority order:
`Security & Safety > Correctness & Data Integrity > Async & Concurrency > Type Safety > Test Gaps > Maintainability`.

- **`CRITICAL` (must fix before merge):** Any security flaw (secrets, SQLi,
  BOLA/authz bypass, SSRF, unsafe subprocess/deserialization, missing fail-closed
  handling), data loss/corruption, unawaited coroutine dropping work, or race
  condition on shared state.
- **`WARNING` (should fix before merge):** Missing negative/boundary tests,
  unbounded queries/retries/fan-out, N+1 query amplification, swallowed
  exceptions, `type: ignore` hiding real mismatches, or breaking API changes.
- **`NOTE` (optional improvement):** Clarity, naming, or local simplification
  suggestions.

## 2. Python Silent-Bug Checklist

Scan every Python PR for high-frequency Python failure modes:
- **Mutable default arguments** (`def f(x=[])`) or shared class-level mutable
  attributes.
- **Unawaited coroutines** or blocking I/O (`requests`, `time.sleep`) inside
  `async def` (see
  [python-async-concurrency](../../03-async/python-async-concurrency/SKILL.md)).
- **Swallowed errors / `CancelledError`:** Bare `except:` or `except BaseException:`
  without re-raise, or `except Exception: pass`.
- **Missing timeouts:** Outbound HTTP (`httpx`, `requests`), DB, or subprocess
  calls lacking explicit `timeout=`.
- **Naive timestamps:** `datetime.utcnow()` or `datetime.now()` without `UTC`.
- **Type & validation bypasses:** Bare `# type: ignore`, unchecked `cast()`,
  passing untrusted dicts directly into ORM/dataclass constructors (`Model(**raw_dict)`)
  without validating through a strict schema (Pydantic v2 `ConfigDict(extra="forbid")`
  or explicit DRF serializer `fields`), or using DRF `fields = "__all__"`.
- **Database, migration & web-lifecycle traps:**
  - ORM lazy loads inside loops (N+1) or unbounded `SELECT` without `LIMIT`.
  - Blocking PostgreSQL migrations (non-`CONCURRENTLY` indexes or missing
    `lock_timeout`) and firing emails/webhooks/tasks inside `transaction.atomic()`
    instead of `transaction.on_commit()`.
  - Passing a request-scoped FastAPI DB `Session`/`AsyncSession` into
    `BackgroundTasks` (closed-session leak/crash).
- **Test gaps:** Production behavior changed without corresponding unit/contract
  tests or negative error/authz cases.

## 3. Security Escalation Rule

Any security issue discovered during general code review escalates to
[python-security-testing-and-review](../../08-security/python-security-testing-and-review/SKILL.md)
and is graded using Category 8's severity rubric (`CRITICAL`/`HIGH` block merge;
`MEDIUM`/`LOW` tracked without severity inflation). **Never dismiss a code-level
security bug under a "no exploit" pretext** — report `file:line`, CWE/impact,
verification status (`confirmed`/`suspected`/`needs-verification`), and a
concrete secure fix.

## 4. Review Output Format

Report findings grouped by severity with exact `path:line`, concise root cause,
and minimal replacement code. Skip praise filler and skip style rules already
enforced by Ruff.

## References

- [Python PR Review Checklist, Silent Bugs & Test-Gap Rubric](references/review-checklist-and-rubric.md)

---
_License & Provenance: Distributed under the MIT License ([LICENSES/MIT.txt](../../../LICENSES/MIT.txt)). Consolidated from `minhhh_agent-skills/python-code-review` & `code-review-principles` (Apache-2.0, Copyright 2026 Mark Proctor; conceptual lineage only), `agent-skills-standard/common-code-review` & `specialist-test-gap-finder` (MIT), and `software-engineering-skills/code-review-expert` (MIT). See [SOURCES.md](../../../SOURCES.md)._
