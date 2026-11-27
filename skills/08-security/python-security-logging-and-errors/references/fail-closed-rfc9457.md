# Fail-Closed Exception Handling and RFC 9457 Problem Details (OWASP A10:2025)

## Core Principle: Fail Closed, Never Leak Internals

OWASP A10:2025 (*Mishandling of Exceptional Conditions*) highlights two fatal error-handling bugs:
1. **Fail-open security bypasses:** Catching an exception in an auth/policy/rate-limit/signature check and returning `True` or falling through.
2. **Information leakage:** Returning Python stack traces, SQL errors, file paths, secret env values, or framework versions in HTTP 4xx/5xx responses.

Always fail **closed** (`return False` / `raise PermissionError` / `HTTP 503`) on unexpected security-boundary exceptions, and return standardized **RFC 9457** (`application/problem+json`, obsoleting RFC 7807) payloads to clients.

## FastAPI Global Exception Handler Pattern

```python
import uuid
import structlog
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

log = structlog.get_logger()
app = FastAPI()

@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    correlation_id = getattr(request.state, "request_id", None) or str(uuid.uuid4())
    route_obj = request.scope.get("route")
    route_template = getattr(route_obj, "path", "unmatched")
    log.error(
        "unhandled_exception",
        correlation_id=correlation_id,
        method=request.method,
        route=route_template,
        exc_info=exc,
    )
    return JSONResponse(
        status_code=500,
        media_type="application/problem+json",
        content={
            "type": "https://errors.example.com/internal-error",
            "title": "Internal Server Error",
            "status": 500,
            "detail": "An unexpected error occurred. Reference the instance ID when contacting support.",
            "instance": f"urn:incident:{correlation_id}",
        },
    )
```

> **Middleware exception boundary:** In Starlette/FastAPI, `@app.exception_handler(Exception)` attaches to `ExceptionMiddleware` (inside user HTTP middleware). Exceptions raised *inside* outer auth/logging middleware bypass `@app.exception_handler(Exception)` and reach `ServerErrorMiddleware` unless handled fail-closed in the middleware itself or in an outer ASGI error-normalization wrapper. Also prefer `urn:incident:{correlation_id}` over `urn:uuid:...` unless `correlation_id` is strictly validated as an RFC 9562 UUID.

## Fail-Closed Policy Guard Pattern

```python
def is_authorized(policy_client, actor_id: str, action: str, resource_id: str) -> bool:
    try:
        return bool(policy_client.evaluate(actor_id=actor_id, action=action, resource_id=resource_id))
    except Exception as exc:  # noqa: BLE001 — fail closed on policy engine errors
        log.error(
            "authz_policy_evaluation_failed",
            actor_id=actor_id,
            action=action,
            resource_id=resource_id,
            error_type=type(exc).__name__,
        )
        return False
```

## Anti-Patterns to Reject

- `DEBUG = True` in production ASGI/WSGI apps.
- `except Exception: pass` around authorization, CSRF, JWT verification, TLS validation, or transaction commits.
- Returning `{"error": str(exc)}` directly to HTTP clients (exposes database table names, internal hostnames, or library stack internals).
- Distinguishing `"user does not exist"` vs `"wrong password"` on login or password-reset endpoints (prevents account enumeration).
