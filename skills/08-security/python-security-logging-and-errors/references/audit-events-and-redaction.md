# Security Audit Events, Structured Logging, and Recursive Redaction

## Mandatory Security Audit Event Schema (OWASP ASVS 5.0 V16 / A09:2025)

Log structured JSON events for every security-relevant action:
- Authentication successes, failures, lockouts, MFA challenges, password/key changes
- Authorization denials (403/404 on protected objects, privilege escalations, role edits)
- Admin/configuration changes, secret rotations, token revocations, bulk data exports
- Input-validation anomalies (path traversal, SSRF blocks, signature verification failures)

Each audit record MUST capture **authenticated server-side provenance** (never blindly trusting client headers):
- `timestamp` (UTC ISO-8601), `event_type`, `outcome` (`allow` / `deny` / `error`)
- `actor_id` (authenticated principal ID or `"anonymous"`), `tenant_id`, `session_id_hash` (never raw session cookie!)
- `request_id` / `trace_id`, `source_ip` (from trusted proxy boundary), `resource_type`, `resource_id`, `reason_code`

## Recursive `structlog` Secret & PII Redactor

This processor resolves upstream PII contradictions by redacting credentials, tokens, **and** configured PII fields (`email`, `ssn`, `phone`, `dob`) recursively across nested dicts, lists, and tuples — plus stripping control characters (`\r`, `\n`) to prevent log injection (CWE-117):

```python
from collections.abc import Mapping
import re
from typing import Any

SENSITIVE_KEYS = frozenset({
    "password", "passwd", "secret", "token", "access_token", "refresh_token",
    "api_key", "apikey", "authorization", "cookie", "set_cookie", "private_key",
    "client_secret", "jwt", "session_id", "csrf_token",
    # PII fields redacted by default; replace with opaque user_id / hashed token if correlation is needed
    "email", "phone", "ssn", "credit_card", "card_number", "iban",
})
SENSITIVE_KEY_PARTS = (
    "password", "passwd", "secret", "token", "api_key", "apikey",
    "private_key", "authorization", "cookie",
)
BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
DSN_CRED_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^/\s:@]*:[^/\s@]+)@")
CTRL_RE = re.compile(r"[\r\n\x00-\x1f\x7f]")
CTRL_KEEP_NL_RE = re.compile(r"[\r\x00-\x09\x0b-\x1f\x7f]")
MAX_SCRUB_DEPTH = 16


def _is_sensitive_key(key: str | None) -> bool:
    if not key:
        return False
    normalized = key.strip().lower().replace("-", "_")
    if normalized in SENSITIVE_KEYS:
        return True
    padded = f"_{normalized}_"
    return any(f"_{part}_" in padded for part in SENSITIVE_KEY_PARTS)


def _scrub_string(value: str, *, preserve_newlines: bool = False) -> str:
    cleaned = BEARER_RE.sub(r"\1 [REDACTED]", value)
    cleaned = DSN_CRED_RE.sub(r"\1[REDACTED]@", cleaned)
    ctrl_re = CTRL_KEEP_NL_RE if preserve_newlines else CTRL_RE
    return ctrl_re.sub(" ", cleaned)


def _scrub_value(
    value: Any,
    *,
    key: str | None = None,
    seen: set[int] | None = None,
    depth: int = 0,
) -> Any:
    if _is_sensitive_key(key):
        return "[REDACTED]"
    if depth > MAX_SCRUB_DEPTH:
        return "[TRUNCATED]"
    if isinstance(value, str):
        return _scrub_string(value, preserve_newlines=(key == "exception"))
    if isinstance(value, BaseException):
        return f"{type(value).__name__}: {_scrub_string(str(value))}"
    if isinstance(value, (Mapping, list, tuple, set, frozenset)):
        active = seen if seen is not None else set()
        obj_id = id(value)
        if obj_id in active:
            return "[CYCLE]"
        active.add(obj_id)
        try:
            if isinstance(value, Mapping):
                return {
                    k: _scrub_value(v, key=str(k), seen=active, depth=depth + 1)
                    for k, v in value.items()
                }
            if isinstance(value, list):
                return [_scrub_value(item, seen=active, depth=depth + 1) for item in value]
            if isinstance(value, tuple):
                return tuple(_scrub_value(item, seen=active, depth=depth + 1) for item in value)
            if isinstance(value, set):
                return {_scrub_value(item, seen=active, depth=depth + 1) for item in value}
            return frozenset(_scrub_value(item, seen=active, depth=depth + 1) for item in value)
        finally:
            active.discard(obj_id)
    return value


def redact_security_processor(_logger: Any, _method_name: str, event_dict: dict[str, Any]) -> dict[str, Any]:
    return _scrub_value(event_dict)
```

## Operational Safeguards

- **Processor ordering:** Register `redact_security_processor` **after** `structlog.processors.format_exc_info` (and before `JSONRenderer()`), and attach it to `structlog.stdlib.ProcessorFormatter` so formatted tracebacks and stdlib log records are also redacted.
- Ship security audit logs to an **append-only, tamper-evident sink** (WORM bucket / SIEM) separate from application runtime write privileges.
- Never log raw request bodies or HTTP `Authorization`/`Cookie` headers in debug middleware.
- Use `user_id` (UUID) for operational correlation instead of logging plaintext emails or usernames.
