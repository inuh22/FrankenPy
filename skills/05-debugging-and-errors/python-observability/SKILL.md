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
import logging
import structlog

SENSITIVE_KEYS = frozenset({
    "password", "secret", "token", "access_token", "refresh_token",
    "api_key", "authorization", "cookie", "email", "ssn",
})


def redact_sensitive(_logger: object, _method: str, event_dict: dict) -> dict:
    for key in list(event_dict):
        if key.lower() in SENSITIVE_KEYS:
            event_dict[key] = "[REDACTED]"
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
            redact_sensitive,
            structlog.processors.format_exc_info,
            renderer,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(logging.INFO),
    )
```

For recursive nested-dict redaction and security audit schemas, see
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
