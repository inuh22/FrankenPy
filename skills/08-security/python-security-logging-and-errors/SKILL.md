---
name: python-security-logging-and-errors
description: Security logging, SIEM audit events, PII/secret redaction, and fail-closed exception privacy in Python aligned with OWASP Top 10:2025 (A09 Security Logging & Alerting Failures, A10 Mishandling of Exceptional Conditions), OWASP ASVS 5.0.0 (V16), and IETF RFC 9457. Covers mandatory security audit events, server-derived caller provenance, structlog redaction processors, brute-force/exfiltration alerting signals, and sanitized Problem Details error responses. Use when designing audit logs, redacting PII/secrets, or hardening global exception handlers.
metadata:
  category: 08-security
  python_baseline: ">=3.11"
  standards:
    - OWASP Top 10:2025 (A09, A10)
    - OWASP ASVS 5.0.0 (V16)
    - IETF RFC 9457 (Problem Details)
---

# Python Security Logging & Secure Error Handling

Defensive patterns for **OWASP Top 10:2025 A09 (Security Logging and Alerting
Failures)**, **A10 (Mishandling of Exceptional Conditions)**, and **OWASP ASVS
5.0.0 (V16)**.

Read [`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) for shared operating rules.

## When NOT to Use

- **General Prometheus metrics, OpenTelemetry spans, or non-security logging ergonomics** — see
  [`python-observability`](../../05-debugging-and-errors/python-observability/SKILL.md).
- **Exception hierarchies, `tenacity` retries, timeouts, or circuit breakers** — see
  [`python-error-handling-and-resilience`](../../05-debugging-and-errors/python-error-handling-and-resilience/SKILL.md).

## 1. Mandatory Security Audit Events (OWASP A09:2025 / ASVS V16)

Emit structured JSON audit records for every security-relevant event so SIEM
pipelines can correlate and alert:
- **Authentication:** login success (`INFO`), login failure (`WARNING`), MFA
  challenges/failures, password/key reset requests, session revocation/logout.
- **Authorization:** access denials (`403`), cross-tenant/BOLA rejections,
  privilege/role changes, admin actions, impersonation start/stop.
- **Data & Config Integrity:** bulk exports/deletions, secret/API-key rotation,
  webhook/permission-policy mutations, validation/deserialization rejections.

### Authenticated Provenance Rule
- Derive `actor_id`, `tenant_id`, and `auth_method` strictly from the
  **server's resolved authenticated context** — never trust caller-supplied
  headers or body fields (`X-User-Id`, `actor`) for audit attribution.
- Persist security logs to centralized, append-only or tamper-evident storage
  (never local-disk-only files on ephemeral containers).
- Configure alerting thresholds for repeated auth failures (brute force /
  credential stuffing), anomalous bulk reads (exfiltration), and privilege
  escalation attempts.

## 2. Strict PII & Secret Redaction (`structlog` Processor)

Treat **passwords, tokens, API keys, `Authorization` headers, cookies, session
IDs, `email`, phone numbers, payment data, and raw `user.__dict__`** as
sensitive/PII. Log only opaque identifiers (`user_id`, `tenant_id`,
`correlation_id`, action, resource ID, outcome).

```python
from collections.abc import Mapping, MutableMapping
import re
from typing import Any

_REDACTED_KEYS: frozenset[str] = frozenset({
    "password",
    "passwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "set_cookie",
    "private_key",
    "client_secret",
    "jwt",
    "session_id",
    "csrf_token",
    "email",
    "phone",
    "ssn",
    "dob",
    "credit_card",
    "card_number",
    "iban",
})
_SENSITIVE_KEY_PARTS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "authorization",
    "cookie",
    "session_id",
    "jwt",
    "ssn",
    "credit_card",
    "card_number",
    "iban",
)
_PII_KEY_SUFFIXES: tuple[str, ...] = ("_email", "_phone", "_phone_number")
_SAFE_META_SUFFIXES: tuple[str, ...] = ("_count", "_verified", "_sent", "_enabled", "_limit", "_budget")
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_DSN_CRED_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{0,31}://)([^/\s:@]{0,128}:[^/\s@]{1,256})@"
)
_CTRL_RE = re.compile(r"[\r\n\x00-\x1f\x7f]")
_CTRL_KEEP_NL_RE = re.compile(r"[\r\x00-\x09\x0b-\x1f\x7f]")
_MAX_SCRUB_DEPTH = 16


def _is_sensitive_key(key: Any) -> bool:
    normalized = _CAMEL_RE.sub(r"\1_\2", str(key).strip()).lower().replace("-", "_")
    if normalized in _REDACTED_KEYS:
        return True
    if normalized.endswith(_SAFE_META_SUFFIXES):
        return False
    if normalized == "phone_number" or normalized.endswith(_PII_KEY_SUFFIXES):
        return True
    padded = f"_{normalized}_"
    return any(f"_{part}_" in padded for part in _SENSITIVE_KEY_PARTS)


def _scrub_string(value: str, *, preserve_newlines: bool = False) -> str:
    cleaned = _BEARER_RE.sub(r"\1 [REDACTED]", value)
    if "://" in cleaned:
        cleaned = _DSN_CRED_RE.sub(r"\1[REDACTED]@", cleaned)
    ctrl_re = _CTRL_KEEP_NL_RE if preserve_newlines else _CTRL_RE
    return ctrl_re.sub(" ", cleaned)


def redact_sensitive_fields(
    _logger: Any,
    _method_name: str,
    event_dict: MutableMapping[str, Any],
) -> MutableMapping[str, Any]:
    """Structlog processor that recursively redacts secrets and PII safely.

    Register this processor AFTER `structlog.processors.format_exc_info` (and wire
    it into `structlog.stdlib.ProcessorFormatter` for stdlib loggers) so rendered
    tracebacks and exception messages are also scrubbed before serialization.
    """

    def _scrub(obj: Any, *, seen: set[int], depth: int, preserve_newlines: bool = False) -> Any:
        if depth > _MAX_SCRUB_DEPTH:
            return "[TRUNCATED]"
        if isinstance(obj, str):
            return _scrub_string(obj, preserve_newlines=preserve_newlines)
        if isinstance(obj, BaseException):
            return f"{type(obj).__name__}: {_scrub_string(str(obj))}"
        if isinstance(obj, (Mapping, list, tuple, set, frozenset)):
            obj_id = id(obj)
            if obj_id in seen:
                return "[CYCLE]"
            seen.add(obj_id)
            try:
                if isinstance(obj, Mapping):
                    return {
                        k: "[REDACTED]"
                        if _is_sensitive_key(k)
                        else _scrub(v, seen=seen, depth=depth + 1)
                        for k, v in obj.items()
                    }
                if isinstance(obj, list):
                    return [_scrub(item, seen=seen, depth=depth + 1) for item in obj]
                if isinstance(obj, tuple):
                    return tuple(_scrub(item, seen=seen, depth=depth + 1) for item in obj)
                if isinstance(obj, set):
                    return {_scrub(item, seen=seen, depth=depth + 1) for item in obj}
                return frozenset(_scrub(item, seen=seen, depth=depth + 1) for item in obj)
            finally:
                seen.discard(obj_id)
        return obj

    seen: set[int] = {id(event_dict)}
    for key in list(event_dict.keys()):
        if _is_sensitive_key(key):
            event_dict[key] = "[REDACTED]"
        else:
            event_dict[key] = _scrub(
                event_dict[key],
                seen=seen,
                depth=1,
                preserve_newlines=(str(key) == "exception"),
            )
    return event_dict
```

- **Processor ordering & stdlib logs:** Place `redact_sensitive_fields` **after**
  `structlog.processors.format_exc_info` and before `JSONRenderer()`, and wire it
  into `structlog.stdlib.ProcessorFormatter` so third-party stdlib log records
  and formatted tracebacks are scrubbed too.

- **URL query-string secret hygiene:** Never log raw `str(request.url)` or raw
  query strings (`?token=`, `?api_key=`, `?code=`); log only the matched route
  template (`request.scope["route"].path`) or strip/redact sensitive query
  parameters before emitting request logs.
- **Log-injection defense:** Emitting structured JSON via `structlog.processors.JSONRenderer()`
  escapes newlines (`\r`, `\n`), preventing forged multi-line log entries.
- **Honest limit:** Redaction prevents *future* log leakage — it never undoes
  prior exposure in streams, crash dumps, or external traces.

## 3. Fail-Closed Exception Handling & RFC 9457 Error Privacy (OWASP A10:2025)

OWASP Top 10:2025 elevated **Mishandling of Exceptional Conditions (A10)** to a
standalone Top 10 risk:
1. **Fail closed on security boundaries:** If an auth verifier, policy engine,
   rate limiter, or DB lookup raises an unexpected exception, **deny access**
   and return `503`/`500` — never fall through to `allow` or `default_role`.
2. **Strict internal vs. external error boundary:**
   - **Internal (server-side redacted logs):** Full exception type, sanitized
     context, traceback (`logger.exception`), and `correlation_id`.
   - **External (HTTP response):** Generic **RFC 9457** `application/problem+json`
     payload carrying only `type`, `title`, `status`, generic `detail`, and
     `instance` (the `correlation_id` for support triage) — **never** `str(exc)`,
     stack traces, SQL statements, file paths, or library versions.
3. **Production `DEBUG=False`:** Always drive debug flags from environment
   defaulting to `False`.

```python
import uuid
import structlog

logger = structlog.get_logger(__name__)


def build_safe_500_response(exc: Exception, *, correlation_id: str | None = None) -> tuple[dict[str, object], int]:
    """Log full server-side detail; return sanitized RFC 9457 Problem Details."""
    incident_id = correlation_id or str(uuid.uuid4())
    logger.exception("unhandled_server_error", correlation_id=incident_id, exc_info=exc)
    body: dict[str, object] = {
        "type": "about:blank",
        "title": "Internal Server Error",
        "status": 500,
        "detail": "An unexpected error occurred. Quote the instance ID when contacting support.",
        "instance": f"urn:incident:{incident_id}",
    }
    return body, 500
```

## Anti-Patterns (Never Ship)

- **BAD — Returning raw exceptions to clients:** `return {"error": str(exc)}, 500` (leaks SQL, paths, stack internals).
- **BAD — Logging raw `user.__dict__`, `request.headers`, tokens, or `user.email` in plaintext.**
- **BAD — Fail-open `except Exception: return True`** inside an authorization or validation check.
- **BAD — Dumping `env | grep SECRET` during incident debugging** (use presence-only checks such as `[ -n "${VAR:-}" ] && printf 'SET\n' || printf 'UNSET\n'` — never combine `${VAR:+SET}` with `${VAR:-UNSET}`, which prints the raw secret value when set).

## References

- [references/audit-events-and-redaction.md](references/audit-events-and-redaction.md)
- [references/fail-closed-rfc9457.md](references/fail-closed-rfc9457.md)

---

*License & Provenance: Distributed under the MIT License
([`LICENSES/MIT.txt`](../../../LICENSES/MIT.txt)). Consolidated and
security-remediated from `agent-skills-standard` (`common-security-standards` &
`common-error-handling`, MIT, Copyright (c) 2026 Hoang Nguyen) and
`software-engineering-skills` (`python-observability`, MIT, Copyright (c) 2026
Wesley Egberto); historical remediation provenance noted for
`minhhh/agent-skills` (`python-security-audit`, Apache-2.0, Copyright 2026 Mark
Proctor, `mdproctor/cc-praxis`; independently authored with zero retained
Apache-2.0 expression). FrankenPy changes: resolved internal `email`-logging
contradiction (SEC-13), elevated OWASP A09/A10:2025 & RFC 9457 patterns, and
added recursive `structlog` redaction processor. See
[`../../../SOURCES.md`](../../../SOURCES.md) and
[`../../../NOTICE`](../../../NOTICE).*
