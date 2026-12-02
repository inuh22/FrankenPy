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

**Boundaries:** Security audit-event catalogs, SIEM alerting rules, canonical
secret/PII redaction (`redact_sensitive_fields`), and OWASP A09/A10 compliance
policies live in
[python-security-logging-and-errors](../../08-security/python-security-logging-and-errors/SKILL.md).
Deployment probes and Nginx/Gunicorn/Uvicorn lifecycle live in
[python-web-deployment](../../07-tooling-and-packaging/python-web-deployment/SKILL.md);
root-cause failure investigation (`pdb`/`faulthandler`/`git bisect`) in
[python-debugging](../python-debugging/SKILL.md).

## 0. 3-Tier Observability Adoption Ladder

Adopt observability proportionally to your system's operational scale — do not
wire a full Prometheus + OTel collector stack before you have clean JSON logs
and error tracking:

| Tier | When to Use | What to Ship |
| --- | --- | --- |
| **Tier 1 — Web-App Baseline (Day 1)** | Every production Django / FastAPI app | Structured JSON logging (`structlog` + `ProcessorFormatter` + canonical `redact_sensitive_fields`), sanitized `X-Request-ID` correlation, `/healthz` vs. `/readyz` probes, and error tracking (e.g., Sentry with `send_default_pii=False` & `before_send` scrubbing) |
| **Tier 2 — Service Metrics** | Growing production services with SLOs & autoscaling | Prometheus RED counters/histograms with bounded `route_template` labels (plus `PROMETHEUS_MULTIPROC_DIR` for multi-worker Gunicorn/Uvicorn) |
| **Tier 3 — Distributed Tracing** | Multi-service / async-worker architectures | OpenTelemetry W3C `traceparent` propagation + `BatchSpanProcessor` + OTLP exporter (sampling out `/healthz`/`/readyz`) |

## 1. Structured JSON Logging with Canonical Secret/PII Redaction

- Configure `structlog` once inside your application startup entrypoint —
  **never** at module import time.
- Emit **JSON** in production (neutralizes newline/CRLF log injection) and
  register the **canonical `redact_sensitive_fields` processor** from
  [`python-security-logging-and-errors/SKILL.md`](../../08-security/python-security-logging-and-errors/SKILL.md#2-strict-pii--secret-redaction-structlog-processor)
  **after** `structlog.processors.format_exc_info` and **before** the renderer
  (and inside `structlog.stdlib.ProcessorFormatter` so `uvicorn`/`django`/stdlib
  log records are scrubbed too).
- Bind `request_id`, `trace_id`, and opaque `tenant_id` / `user_id` via
  `structlog.contextvars.bind_contextvars(...)` per request (clear on request
  entry and exit).

```python
import logging
import structlog

# Import canonical `redact_sensitive_fields` from your app's security logging module
# (canonical implementation: skills/08-security/python-security-logging-and-errors/SKILL.md).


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
            redact_sensitive_fields,  # MUST run AFTER format_exc_info so formatted tracebacks are scrubbed
            renderer,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(logging.INFO),
    )
```

For full `structlog.stdlib.ProcessorFormatter` stdlib/uvicorn/django wiring,
SIEM audit schemas, and RFC 9457 error privacy, see
[python-security-logging-and-errors](../../08-security/python-security-logging-and-errors/SKILL.md)
and [audit-events-and-redaction.md](../../08-security/python-security-logging-and-errors/references/audit-events-and-redaction.md).

## 2. Health Probes, Error Tracking & Metrics (Tier 1–2)

- **Health probes:** Keep `/healthz` (process liveness — zero DB/Redis I/O)
  distinct from `/readyz` (dependency readiness — checks DB/Redis before
  accepting traffic).
- **Error tracking (Sentry / Rollbar / GlitchTip):** Set
  `send_default_pii=False`, strip `Authorization`/`Cookie` headers and secrets
  in `before_send`, and attach sanitized `request_id` / opaque `tenant_id`.
- **Prometheus RED metrics (Rate, Errors, Duration):**
  - **Strictly bound label cardinality:** Allowed labels are low-cardinality
    enums (`method`, `route_template`, `status_class`, `dependency`).
  - **NEVER put unbounded values in metric labels:** `user_id`, `tenant_id`,
    `order_id`, raw URL paths with IDs, or email addresses cause memory
    exhaustion in Prometheus/OTel collectors.
  - **Multi-worker Gunicorn/Uvicorn warning:** Default `prometheus_client`
    registries are per-process; under multi-worker deployments configure
    `PROMETHEUS_MULTIPROC_DIR` (cleaned on startup) or push/aggregate via OTel.

## 3. OpenTelemetry Distributed Tracing (Tier 3)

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
