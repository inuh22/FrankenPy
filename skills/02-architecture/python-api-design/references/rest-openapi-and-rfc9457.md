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
- For `500` errors, keep `detail` generic and include only the correlation `instance` ID — log full tracebacks internally (see [python-security-logging-and-errors](../../../08-security/python-security-logging-and-errors/SKILL.md)).

## OpenAPI 3.1 Documentation Practices

- Generate OpenAPI 3.1 directly from Pydantic v2 models + FastAPI route decorators (or `drf-spectacular` for Django DRF) — never hand-maintain YAML that drifts from code.
- Provide `summary`, `responses={400: ..., 401: ..., 403: ..., 404: ...}`, and realistic non-sensitive `examples` in Pydantic `Field(examples=[...])`.
- In production, gate `/docs`, `/redoc`, and `/openapi.json` behind authentication or an internal network boundary if your API surface is private.

## Idempotency on Mutations

For payment, order-creation, or webhook-ingestion `POST` endpoints:
1. Accept an `Idempotency-Key` header (UUIDv4/ULID, max 128 chars).
2. Store `(tenant_id, idempotency_key, request_hash, response_status, response_body)` in a unique-indexed table/store.
3. Replay the stored response on identical retries; return `409 Conflict` if the same key is reused with a different request payload.
