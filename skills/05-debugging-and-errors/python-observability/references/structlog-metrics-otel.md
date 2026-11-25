# `structlog`, Prometheus Metrics, and OpenTelemetry Integration

## Request Correlation Middleware Pattern

Bind correlation context at request entry and clear it immediately so pooled async tasks never bleed context across requests:

```python
import uuid
import structlog


async def bind_request_context(request, call_next):
    structlog.contextvars.clear_contextvars()
    request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
    # Sanitize untrusted header length/charset before binding
    safe_req_id = request_id[:64] if request_id.isascii() else str(uuid.uuid4())
    structlog.contextvars.bind_contextvars(
        request_id=safe_req_id,
        method=request.method,
        route=request.url.path,
    )
    response = await call_next(request)
    response.headers["X-Request-ID"] = safe_req_id
    return response
```

## Prometheus RED Metrics (Bounded Cardinality)

- `http_requests_total{method, route, status_class}` (Counter — use parameterized route `/api/v1/orders/{order_id}`, NEVER raw URLs with UUIDs!)
- `http_request_duration_seconds{method, route}` (Histogram with SLO-aligned buckets)
- `db_pool_connections_in_use{pool}` (Gauge for saturation)

## OpenTelemetry Tracing Best Practices

- Configure `TracerProvider` + `BatchSpanProcessor` + OTLP exporter at application startup (not import time).
- Add `trace_id` and `span_id` from `opentelemetry.trace.get_current_span()` inside a `structlog` processor so logs link directly to distributed traces.
- Sample high-volume health checks (`/healthz`, `/readyz`) out of trace exporters to control cost and noise.
- Never attach secrets, bearer headers, cookies, or unredacted PII to span attributes or span events.
