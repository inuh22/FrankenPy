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

> **Middleware exception boundary:** In Starlette/FastAPI, `@app.exception_handler(Exception)` attaches to `ExceptionMiddleware` (inside user HTTP middleware). Exceptions raised *inside* outer auth/logging middleware bypass `@app.exception_handler(Exception)` and reach `ServerErrorMiddleware` unless handled fail-closed in the middleware itself or in an outer ASGI error-normalization wrapper. Conversely, exceptions raised inside wrapped `receive()` callbacks (such as `MaxBodySizeMiddleware`'s `BodyTooLargeError`) *are* intercepted by `@app.exception_handler(Exception)` unless you also register a dedicated `@app.exception_handler(BodyTooLargeError)` returning HTTP `413`. Also prefer `urn:incident:{correlation_id}` over `urn:uuid:...` unless `correlation_id` is strictly validated as an RFC 9562 UUID.

## Django / DRF Error Privacy (`@sensitive_variables` & Custom `EXCEPTION_HANDLER`)

Decorate auth/payment views with `@sensitive_post_parameters(...)` and
`@sensitive_variables(...)` so Django crash reports scrub secrets, and wire a
custom DRF `EXCEPTION_HANDLER` returning RFC 9457 Problem Details without
leaking unhandled exception messages:

```python
import uuid
import structlog
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from rest_framework.response import Response
from rest_framework.views import exception_handler as drf_default_exception_handler

log = structlog.get_logger()


@sensitive_post_parameters("password", "token", "card_number")
@sensitive_variables("secret_key", "raw_token")
def reset_password_view(request):
    ...


def rfc9457_drf_exception_handler(exc: Exception, context: dict) -> Response:
    response = drf_default_exception_handler(exc, context)
    correlation_id = str(uuid.uuid4())
    if response is not None:
        # Preserve HTTP protocol headers set by DRF (WWW-Authenticate, Retry-After, Allow).
        preserved_headers = {
            k: v
            for k, v in response.headers.items()
            if k.lower() in {"www-authenticate", "retry-after", "allow"}
        }
        return Response(
            {
                "type": f"https://errors.example.com/http-{response.status_code}",
                "title": response.status_text,
                "status": response.status_code,
                "detail": "Request could not be processed.",
                "instance": f"urn:incident:{correlation_id}",
            },
            status=response.status_code,
            headers=preserved_headers,
            content_type="application/problem+json",
        )
    view_name = type(context.get("view")).__name__ if context.get("view") else "unknown"
    log.error("unhandled_drf_exception", correlation_id=correlation_id, view=view_name, exc_info=exc)
    return Response(
        {
            "type": "https://errors.example.com/internal-error",
            "title": "Internal Server Error",
            "status": 500,
            "detail": "An unexpected error occurred. Reference the instance ID when contacting support.",
            "instance": f"urn:incident:{correlation_id}",
        },
        status=500,
        content_type="application/problem+json",
    )
```

Register it in `settings.py` via `REST_FRAMEWORK["EXCEPTION_HANDLER"] = "myproject.errors.rfc9457_drf_exception_handler"`.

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
