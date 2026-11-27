---
name: python-error-handling-and-resilience
description: >-
  Designing clean Python exception hierarchies, fail-fast boundary validation,
  explicit causality chaining (raise ... from exc), deterministic resource
  cleanup (contextmanager/ExitStack), partial-failure batch reporting, and
  resilient external-call handling (tenacity exponential backoff + jitter,
  transient-only allowlists, idempotency keys, explicit timeouts, circuit
  breakers, bulkheads). Use when designing exceptions, retries, or fault-tolerant clients.
---

# Python Error Handling & Resilience

Handle failures explicitly, preserve exception causality, release resources
deterministically, and make external calls resilient without triggering retry
storms or duplicate side effects. Read
[`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) first.

**Boundaries:** Security audit logging & OWASP A10:2025 external error-privacy
policies live in
[python-security-logging-and-errors](../../08-security/python-security-logging-and-errors/SKILL.md);
`asyncio` cancellation semantics in
[python-async-concurrency](../../03-async/python-async-concurrency/SKILL.md).

## 1. Exception Hierarchies, Chaining & Deterministic Cleanup

- **Structured domain exceptions:** Inherit application exceptions from a
  single project root (`AppError(Exception)`) with focused subclasses
  (`ValidationError`, `NotFoundError`, `ConflictError`, `TransientUpstreamError`)
  so callers handle explicit exception types instead of parsing error strings.
- **Explicit exception chaining (PEP 3134):** Always preserve root causes with
  `raise DomainError("...") from exc` when translating exceptions across layer
  boundaries; use `from None` only when deliberately concealing sensitive
  internal details at an external trust boundary.
- **Never enforce runtime or security checks with `assert`:** Per the official
  Python Language Reference, `python -O` removes `assert` statements; raise
  `ValueError` or `PermissionError` for real validation and authorization.
- **Deterministic rollback & cleanup:** Manage handles and partial state via
  context managers (`with` / `contextlib.ExitStack`, returning `typing.Self`
  from `__enter__`). Never leak raw `str(exc)` or tracebacks to untrusted
  clients (see
  [python-security-logging-and-errors](../../08-security/python-security-logging-and-errors/SKILL.md)).

## 2. Safe Retries, Timeouts & Idempotency (TC-08 Remediation)

- **Always set explicit timeouts** on every outbound HTTP, RPC, DB, and
  subprocess call.
- **Retry ONLY transient failures:** Explicitly allowlist transient exceptions
  (`httpx.TimeoutException`, `httpx.ConnectError`, HTTP 429/502/503/504) with
  `tenacity` **exponential backoff + random jitter** and bounded max attempts.
  Never retry `400`, `401`, `403`, `404`, or `422`.
- **Never blindly retry non-idempotent mutations (`POST`):** Retrying a `POST`
  without an `Idempotency-Key` header causes duplicate charges/orders.

```python
import httpx
from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    stop_after_delay,
    wait_exponential_jitter,
)


class AppError(Exception):
    """Project root domain exception."""


class TransientUpstreamError(AppError):
    """Raised on retryable 5xx / 429 / network failures."""


@retry(
    retry=retry_if_exception_type((httpx.TimeoutException, httpx.ConnectError, TransientUpstreamError)),
    stop=stop_after_attempt(4) | stop_after_delay(30),
    wait=wait_exponential_jitter(initial=0.5, max=10.0),
    reraise=True,
)
def submit_charge(client: httpx.Client, *, idempotency_key: str, payload: dict[str, object]) -> dict:
    resp = client.post(
        "/v1/charges",
        json=payload,
        headers={"Idempotency-Key": idempotency_key},
        timeout=httpx.Timeout(5.0, connect=2.0),
    )
    if resp.status_code in (429, 502, 503, 504):
        # Honor Retry-After (via custom tenacity wait callback) for 429/503 in production.
        raise TransientUpstreamError(f"Upstream transient status {resp.status_code}")
    resp.raise_for_status()
    return resp.json()
```

## 3. Stability Patterns for Production Systems

- **Circuit breakers:** Short-circuit calls to an unhealthy dependency after N
  consecutive failures, probe half-open after a cooldown, and fail fast.
- **Bulkheads:** Isolate connection pools and worker concurrency per downstream
  dependency so one slow upstream cannot starve the entire service.
- **Partial-failure batch reporting:** Return explicit `BatchResult(succeeded=[...], failed=[...])`
  dataclasses rather than silently dropping items or aborting a 10,000-item
  batch on item #9,999.

## References

- [Exception Hierarchies, Context Managers & Batch Results](references/exceptions-and-cleanup.md)
- [Retries, Idempotency, Circuit Breakers & Bulkheads](references/retries-and-stability-patterns.md)

---
_Provenance: Consolidated from `agent-skills-standard/python-error-handling` & `common-error-handling` (MIT), `software-engineering-skills/python-error-handling`, `python-resilience`, `python-resource-management`, `error-handling-patterns`, & `release-it` (MIT; remediated TC-08 non-idempotent POST retry, missing `from err`, `datetime.utcnow()`, and string `"Self"`), and official Python documentation (`exceptions`, `contextlib.ExitStack`, PEP 3134, and the `assert` statement reference). See [SOURCES.md](../../../SOURCES.md)._
