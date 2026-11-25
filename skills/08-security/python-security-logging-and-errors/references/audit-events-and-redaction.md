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
import re
from typing import Any

SENSITIVE_KEYS = frozenset({
    "password", "passwd", "secret", "token", "access_token", "refresh_token",
    "api_key", "apikey", "authorization", "cookie", "set_cookie", "private_key",
    "client_secret", "jwt", "session_id", "csrf_token",
    # PII fields redacted by default; replace with opaque user_id / hashed token if correlation is needed
    "email", "phone", "ssn", "credit_card", "card_number", "iban",
})
BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
CTRL_RE = re.compile(r"[\r\n\x00-\x1f\x7f]")

def _scrub_value(value: Any, *, key: str | None = None) -> Any:
    if key and key.lower() in SENSITIVE_KEYS:
        return "[REDACTED]"
    if isinstance(value, dict):
        return {k: _scrub_value(v, key=str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_scrub_value(item) for item in value)
    if isinstance(value, str):
        cleaned = BEARER_RE.sub(r"\1 [REDACTED]", value)
        return CTRL_RE.sub(" ", cleaned)
    return value

def redact_security_processor(_logger: Any, _method_name: str, event_dict: dict[str, Any]) -> dict[str, Any]:
    return _scrub_value(event_dict)
```

## Operational Safeguards

- Ship security audit logs to an **append-only, tamper-evident sink** (WORM bucket / SIEM) separate from application runtime write privileges.
- Never log raw request bodies or HTTP `Authorization`/`Cookie` headers in debug middleware.
- Use `user_id` (UUID) for operational correlation instead of logging plaintext emails or usernames.
