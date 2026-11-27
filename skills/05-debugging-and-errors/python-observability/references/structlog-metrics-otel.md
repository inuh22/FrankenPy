# `structlog`, Prometheus Metrics, and OpenTelemetry Integration

## Request Correlation Middleware Pattern

Bind correlation context at request entry and clear it immediately so pooled async tasks never bleed context across requests:

```python
import re
import uuid
import structlog


_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


async def bind_request_context(request, call_next):
    structlog.contextvars.clear_contextvars()
    raw_request_id = request.headers.get("X-Request-ID") or ""
    # Reject control characters (including CR/LF) and unbounded header values
    safe_req_id = (
        raw_request_id
        if _SAFE_REQUEST_ID_RE.fullmatch(raw_request_id)
        else str(uuid.uuid4())
    )
    structlog.contextvars.bind_contextvars(
        request_id=safe_req_id,
        method=request.method,
    )
    try:
        response = await call_next(request)
        # Starlette/FastAPI populates scope["route"] during call_next (after routing).
        route_obj = request.scope.get("route")
        route_template = getattr(route_obj, "path", "unmatched")
        structlog.contextvars.bind_contextvars(route=route_template)
        structlog.get_logger().info(
            "http_request_completed",
            status_code=response.status_code,
        )
        response.headers["X-Request-ID"] = safe_req_id
        return response
    finally:
        structlog.contextvars.clear_contextvars()
```

> **Routing timing note:** In Starlette/FastAPI HTTP middleware, `request.scope.get("route")` is `None` before `await call_next(request)` because routing happens inside `call_next`. Read `scope["route"]` **after** `call_next` for completion logs and RED metrics; if handler-time logs need the matched route template *before* endpoint execution, bind `route=self.path` inside a custom `APIRoute` subclass (`get_route_handler`) or FastAPI dependency.

## Prometheus RED Metrics (Bounded Cardinality)

- `http_requests_total{method, route, status_class}` (Counter — use parameterized route `/api/v1/orders/{order_id}`, NEVER raw URLs with UUIDs!)
- `http_request_duration_seconds{method, route}` (Histogram with SLO-aligned buckets)
- `db_pool_connections_in_use{pool}` (Gauge for saturation)

## OpenTelemetry Tracing Best Practices

- Configure `TracerProvider` + `BatchSpanProcessor` + OTLP exporter at application startup (not import time).
- Add `trace_id` and `span_id` from `opentelemetry.trace.get_current_span()` inside a `structlog` processor so logs link directly to distributed traces.
- Sample high-volume health checks (`/healthz`, `/readyz`) out of trace exporters to control cost and noise.
- Never attach secrets, bearer headers, cookies, or unredacted PII to span attributes or span events.
