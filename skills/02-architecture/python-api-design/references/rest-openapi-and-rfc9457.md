# REST Conventions, OpenAPI 3.1, and RFC 9457 Problem Details

## RFC 9457 Problem Details (`application/problem+json`)

RFC 9457 obsoletes RFC 7807. Use consistent machine-readable error envelopes across all 4xx and 5xx responses:

```json
{
  "type": "https://api.example.com/problems/validation-error",
  "title": "Request Validation Failed",
  "status": 422,
  "detail": "One or more request fields failed validation.",
  "instance": "urn:uuid:7c9e6679-7425-40de-944b-e07fc1f90ae7",
  "errors": [
    {"field": "limit", "code": "less_than_equal", "message": "Must be <= 100"}
  ]
}
```

- Always set `Content-Type: application/problem+json`.
- For `500` errors, keep `detail` generic and include only the correlation `instance` ID — log full tracebacks internally (see [python-security-logging-and-errors](../../../08-security/python-security-logging-and-errors/SKILL.md) and [fail-closed-rfc9457.md](../../../08-security/python-security-logging-and-errors/references/fail-closed-rfc9457.md) for full FastAPI `@app.exception_handler` and DRF `EXCEPTION_HANDLER` wiring).

```python
# FastAPI RFC 9457 validation-error handler (wire alongside unhandled 500 handler)
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

app = FastAPI()


@app.exception_handler(RequestValidationError)
async def validation_problem_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    return JSONResponse(
        status_code=422,
        media_type="application/problem+json",
        content={
            "type": "https://api.example.com/problems/validation-error",
            "title": "Request Validation Failed",
            "status": 422,
            "detail": "One or more request fields failed validation.",
            "errors": [
                {"field": ".".join(str(p) for p in err["loc"]), "message": err["msg"]}
                for err in exc.errors()
            ],
        },
    )
```

## Partial Updates (`PATCH`) & Deterministic Keyset Pagination

- **`PATCH` semantics:** In FastAPI/Pydantic v2, read `payload.model_dump(exclude_unset=True)` on a strict `extra="forbid"` patch schema so omitted fields are ignored while explicit `null` clears nullable columns; in Django DRF, use `serializer = OrderSerializer(instance, data=request.data, partial=True)` with explicit mutable `fields`.
- **Keyset cursor tie-breaker:** Always order cursor queries by a deterministic tuple `(created_at DESC, id DESC)` and encode both fields into the opaque cursor so rows sharing the exact same timestamp are never skipped or duplicated across pages.

## OpenAPI 3.1 Documentation Practices

- Generate OpenAPI 3.1 directly from Pydantic v2 models + FastAPI route decorators (or `drf-spectacular` for Django DRF) — never hand-maintain YAML that drifts from code.
- Provide `summary`, `responses={400: ..., 401: ..., 403: ..., 404: ...}`, and realistic non-sensitive `examples` in Pydantic `Field(examples=[...])`.
- In production, gate or disable interactive docs when the API is private:

```python
import os
from fastapi import FastAPI

is_prod = os.environ.get("APP_ENV", "production") == "production"
app = FastAPI(
    title="Orders API",
    docs_url=None if is_prod else "/docs",
    redoc_url=None if is_prod else "/redoc",
    openapi_url=None if is_prod else "/openapi.json",
)
```

## Idempotency on Mutations

For payment, order-creation, or webhook-ingestion `POST` endpoints:
1. Accept an `Idempotency-Key` header (UUIDv4/ULID, max 128 chars).
2. Store `(tenant_id, idempotency_key, request_hash, response_status, response_body)` in a unique-indexed table/store.
3. Replay the stored response on identical retries; return `409 Conflict` if the same key is reused with a different request payload.
