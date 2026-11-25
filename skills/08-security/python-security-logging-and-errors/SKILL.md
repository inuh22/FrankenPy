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
from collections.abc import MutableMapping
from typing import Any
import structlog

_REDACTED_KEYS: frozenset[str] = frozenset({
    "password",
    "passwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "authorization",
    "cookie",
    "set-cookie",
    "email",
    "phone",
    "ssn",
    "card_number",
})


def redact_sensitive_fields(
    _logger: Any,
    _method_name: str,
    event_dict: MutableMapping[str, Any],
) -> MutableMapping[str, Any]:
    """Structlog processor that recursively redacts secrets and PII before output."""
    def _scrub(obj: Any) -> Any:
        if isinstance(obj, dict):
            return {
                k: "[REDACTED]" if str(k).lower() in _REDACTED_KEYS else _scrub(v)
                for k, v in obj.items()
            }
        if isinstance(obj, list):
            return [_scrub(item) for item in obj]
        return obj

    for key in list(event_dict.keys()):
        if key.lower() in _REDACTED_KEYS:
            event_dict[key] = "[REDACTED]"
        else:
            event_dict[key] = _scrub(event_dict[key])
    return event_dict
```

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
- **BAD — Dumping `env | grep SECRET` during incident debugging** (use `${VAR:+SET}${VAR:-UNSET}` presence checks only).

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
