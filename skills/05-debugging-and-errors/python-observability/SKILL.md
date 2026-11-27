---
name: python-observability
description: >-
  Instrumenting Python services with structured JSON logging (structlog with
  built-in secret/PII redaction), ContextVar correlation IDs, Four Golden
  Signals / RED Prometheus metrics with bounded label cardinality, and
  OpenTelemetry distributed tracing. Use when adding structured logging,
  correlation IDs, metrics, or tracing to Python services.
---

# Python Observability (Logging, Metrics & Tracing)

Make Python services debuggable in production without leaking secrets/PII or
blowing up metric cardinality. Read
[`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) first.

**Boundaries:** Security audit-event catalogs, SIEM alerting rules, and OWASP
A09/A10 compliance policies live in
[python-security-logging-and-errors](../../08-security/python-security-logging-and-errors/SKILL.md).

## 1. Structured JSON Logging with Default Secret/PII Redaction

- Configure `structlog` once inside your application startup entrypoint —
  **never** at module import time.
- Emit **JSON** in production (neutralizes newline/CRLF log injection) and
  include a **mandatory redaction processor** before the final renderer so
  passwords, tokens, API keys, `Authorization` headers, cookies, and PII
  (`email`, `ssn`) are scrubbed by default.
- Bind `request_id`, `trace_id`, and opaque `tenant_id` / `user_id` via
  `structlog.contextvars.bind_contextvars(...)` per request (clear on request
  entry).

```python
from collections.abc import Mapping, MutableMapping
import logging
import re
from typing import Any
import structlog

SENSITIVE_KEYS = frozenset({
    "password", "passwd", "secret", "token", "access_token", "refresh_token",
    "api_key", "apikey", "authorization", "cookie", "set_cookie", "private_key",
    "client_secret", "jwt", "session_id", "csrf_token", "email", "phone", "ssn",
})
_SENSITIVE_KEY_PARTS = (
    "password", "passwd", "secret", "token", "api_key", "apikey",
    "private_key", "authorization", "cookie",
)
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_DSN_CRED_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^/\s:@]*:[^/\s@]+)@")
_CTRL_RE = re.compile(r"[\r\n\x00-\x1f\x7f]")
_CTRL_KEEP_NL_RE = re.compile(r"[\r\x00-\x09\x0b-\x1f\x7f]")
_MAX_SCRUB_DEPTH = 16


def _is_sensitive_key(key: Any) -> bool:
    normalized = str(key).strip().lower().replace("-", "_")
    if normalized in SENSITIVE_KEYS:
        return True
    padded = f"_{normalized}_"
    return any(f"_{part}_" in padded for part in _SENSITIVE_KEY_PARTS)


def _scrub_string(value: str, *, preserve_newlines: bool = False) -> str:
    cleaned = _BEARER_RE.sub(r"\1 [REDACTED]", value)
    cleaned = _DSN_CRED_RE.sub(r"\1[REDACTED]@", cleaned)
    ctrl_re = _CTRL_KEEP_NL_RE if preserve_newlines else _CTRL_RE
    return ctrl_re.sub(" ", cleaned)


def redact_sensitive(
    _logger: object,
    _method: str,
    event_dict: MutableMapping[str, Any],
) -> MutableMapping[str, Any]:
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
    for key in list(event_dict):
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


def configure_logging(*, json_logs: bool = True) -> None:
    renderer = (
        structlog.processors.JSONRenderer()
        if json_logs
        else structlog.dev.ConsoleRenderer()
    )
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.format_exc_info,
            redact_sensitive,  # MUST run AFTER format_exc_info so formatted tracebacks are scrubbed
            renderer,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(logging.INFO),
    )
```

Wire the same `redact_sensitive` processor into `structlog.stdlib.ProcessorFormatter`
for third-party stdlib loggers. For full SIEM audit schemas and RFC 9457 error privacy, see
[python-security-logging-and-errors](../../08-security/python-security-logging-and-errors/SKILL.md).

## 2. Metrics (RED / Four Golden Signals) & Cardinality Limits

Track **Rate, Errors, Duration** (and Saturation) using Prometheus counters and
histograms:
- **Strictly bound label cardinality:** Allowed labels are low-cardinality
  enums (`method`, `route_template`, `status_class`, `dependency`).
- **NEVER put unbounded values in metric labels:** `user_id`, `tenant_id`,
  `order_id`, raw URL paths with IDs, or email addresses cause memory exhaustion
  in Prometheus/OTel collectors.

## 3. OpenTelemetry Distributed Tracing

- Propagate W3C `traceparent` headers across HTTP (`httpx`), FastAPI/Django,
  DB drivers, and background jobs.
- Inject `trace_id` and `span_id` into `structlog` context so logs and traces
  correlate seamlessly.
- Never attach raw request bodies, SQL bind values containing secrets/PII, or
  `Authorization` headers as span attributes.

## References

- [structlog Pipelines, Prometheus Metrics & OpenTelemetry Setup](references/structlog-metrics-otel.md)

---
_Provenance: Consolidated from `software-engineering-skills/python-observability` (MIT; added default secret/PII redaction processor and startup-only configuration) and `agent-skills-standard/common-observability` (MIT). See [SOURCES.md](../../../SOURCES.md)._
