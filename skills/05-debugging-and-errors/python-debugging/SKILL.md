---
name: python-debugging
description: >-
  Root-cause-first systematic debugging for Python applications and test
  failures: Iron Law (no speculative fixes before root cause), minimal
  reproduction, competing-hypotheses investigation, Python diagnostic tooling
  (pdb/breakpoint, faulthandler, chained tracebacks, git bisect, async task
  dumps), and secret-safe boundary diagnostics. Use when investigating crashes,
  tracebacks, deadlocks, flaky behavior, or unexpected production bugs.
---

# Python Systematic Debugging

Find and prove the **root cause** before editing production code. Never apply
speculative shotgun patches. Read
[`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) first.

**Boundaries:** CPU/memory performance profiling lives in
[python-performance-engineering](../../06-performance-and-data/python-performance-engineering/SKILL.md);
production structured logging/metrics/tracing in
[python-observability](../python-observability/SKILL.md).

## 1. The Iron Law & 4-Phase Protocol

**NO FIXES WITHOUT ROOT-CAUSE EVIDENCE.**

1. **Reproduce & isolate:** Read the **entire** chained traceback (including
   `__cause__` and `__context__`), capture exact inputs/environment, and reduce
   to the smallest deterministic reproduction (ideally a failing `pytest` test).
2. **Form falsifiable hypotheses:** For complex or multi-component failures,
   list 2–3 competing hypotheses and run targeted checks that eliminate wrong
   explanations instead of confirming your first guess.
3. **Trace to the origin:** Instrument boundaries (request → service → DB/queue)
   to find where valid data first becomes corrupt or where control flow
   diverges.
4. **Fix & lock with a regression test:** Fix the root cause (not a downstream
   symptom), verify the new test fails before and passes after the fix, and
   **stop after two failed fix attempts** to re-question your architectural
   assumptions.

## 2. Python Diagnostic Toolkit

- **Interactive debugging (halts execution — local/staging ONLY):**
  `pytest --pdb`, `breakpoint()` (remove all `breakpoint()` calls before commit
  — Ruff `T100` catches strays), and on **Python 3.14+**,
  `python3 -m pdb -p <PID>` (PEP 768 — pauses the target process, so **never**
  attach `pdb -p` to a live production web worker handling user traffic).
- **Non-halting live inspection (safe for production diagnostics):**
  - On **Python 3.14+**, inspect running asyncio task trees without stopping
    the event loop via `python3 -m asyncio ps <PID>` and
    `python3 -m asyncio pstree <PID>`.
  - Run with `python3 -X faulthandler` or register
    `faulthandler.register(signal.SIGUSR1)` (POSIX-only — guard with
    `if hasattr(signal, "SIGUSR1"):` so Windows does not raise `AttributeError`)
    to dump all thread stack traces on demand.
- **Asyncio stalls:** Run with `PYTHONASYNCIODEBUG=1` in dev/staging to flag
  unawaited coroutines and callbacks blocking the event loop > 100 ms; inspect
  live tasks via `asyncio.all_tasks()`.
- **Regression hunting:** Use `git bisect run pytest tests/test_repro.py` to
  pinpoint the exact commit that introduced a regression.

## 3. Common Python Web Failure Signatures

| Symptom / Exception | Typical Root Cause | First Diagnostic Check |
| --- | --- | --- |
| `sqlalchemy.exc.MissingGreenlet` | Lazy relationship or expired attribute accessed inside `async def` | Check `expire_on_commit=False` on `async_sessionmaker` and `selectinload()` / `lazy="raise"` |
| `asyncpg.exceptions.InvalidSQLStatementNameError` or `DuplicatePreparedStatementError` | `asyncpg` prepared statements colliding behind PgBouncer transaction pooling | Set `connect_args={"statement_cache_size": 0}` on `create_async_engine` |
| Random SSL / `server closed the connection unexpectedly` under Gunicorn | `preload_app = True` created DB/Redis pools **before** `fork()` | Disable `preload_app` or initialize/dispose pools inside `post_fork` hook |
| `SynchronousOnlyOperation` in Django async view | Sync ORM query evaluated directly inside `async def` | Switch to async ORM (`aget`/`afilter`/`async for`) or `sync_to_async` |

## 4. Secret-Safe Boundary Diagnostics

**Never** dump raw `os.environ`, HTTP `Authorization`/`Cookie` headers, tokens,
or PII to stdout, stderr, or log files during debugging. Check **presence
only**:

```bash
# Safe presence-only check (never prints secret values; works under `set -u`)
printf 'APP_SECRET=%s DB_URL=%s\n' \
  "$([ -n "${APP_SECRET:-}" ] && printf SET || printf UNSET)" \
  "$([ -n "${DATABASE_URL:-}" ] && printf SET || printf UNSET)"
```

Never leave `DEBUG = True`, `pdb`, verbose trace dumps, or unauthenticated
diagnostic endpoints enabled in production.

## References

- [Python Debugging Tools, Competing Hypotheses & Boundary Tracing](references/python-debug-tools-and-hypotheses.md)

---
_Provenance: Consolidated from `minhhh_agent-skills/gemini-superpowers/systematic-debugging` (MIT, Copyright Barret Storck; remediated SEC-13 `env | grep` secret dump), `agent-skills-standard/common-debugging` (MIT), and `software-engineering-skills/debugging-strategies` & `parallel-debugging` (MIT). See [SOURCES.md](../../../SOURCES.md)._
