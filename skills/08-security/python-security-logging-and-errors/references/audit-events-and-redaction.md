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

## Recursive `structlog` Secret & PII Redactor (Canonical Location)

Use the **single canonical `redact_sensitive_fields` implementation** defined in
[`../SKILL.md`](../SKILL.md#2-strict-pii--secret-redaction-structlog-processor)
rather than copying divergent redactors across services. It recursively redacts
credentials, tokens, and PII (`email`, `phone`, `ssn`, `dob`, `credit_card`,
`card_number`, `iban`) across nested mappings/lists/tuples/sets, strips control
characters (`\r`, `\n`) to prevent log injection (CWE-117), scrubs embedded
`Bearer`/`Basic` tokens and DSN credentials, handles circular references, and
bounds recursion depth.

## Intercepting Stdlib, Uvicorn & Django Logs (`ProcessorFormatter`)

Third-party libraries (`uvicorn.access`, `django.request`, `sqlalchemy.engine`,
`httpx`) log through Python's stdlib `logging`, bypassing `structlog.configure()`
unless routed through `structlog.stdlib.ProcessorFormatter`:

```python
import logging
import sys
import structlog

# Import canonical `redact_sensitive_fields` from your security logging module
# (defined in ../SKILL.md).


def configure_redacted_logging(level: int = logging.INFO) -> None:
    shared_processors = [
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        structlog.processors.format_exc_info,
        redact_sensitive_fields,  # runs AFTER format_exc_info and BEFORE JSONRenderer
    ]
    formatter = structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=shared_processors,
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            structlog.processors.JSONRenderer(),
        ],
    )
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level)

    structlog.configure(
        processors=[
            *shared_processors,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=True,
    )
```

## Operational Safeguards

- **Processor ordering:** Register `redact_sensitive_fields` **after** `structlog.processors.format_exc_info` (and before `JSONRenderer()`), and attach it to `structlog.stdlib.ProcessorFormatter` so formatted tracebacks and stdlib log records are also redacted.
- Ship security audit logs to an **append-only, tamper-evident sink** (WORM bucket / SIEM) separate from application runtime write privileges.
- Never log raw request bodies or HTTP `Authorization`/`Cookie` headers in debug middleware.
- Use `user_id` (UUID) for operational correlation instead of logging plaintext emails or usernames.
