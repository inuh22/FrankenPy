---
name: python-api-design
description: >-
  Designing clean, maintainable, evolvable Python REST and GraphQL APIs
  (FastAPI, Starlette, Django DRF): HTTP verb/status semantics, resource
  modeling, /v1/ versioning, RFC 9745/8594 deprecation headers, cursor
  pagination with server-enforced bounds, OpenAPI 3.1 contract docs, RFC 9457
  Problem Details, and breaking-change detection. Use when designing endpoints,
  OpenAPI specs, pagination, versioning, error envelopes, or reviewing API diffs.
---

# Python API Design & Contract Evolution

Design predictable, self-documenting, secure-by-default Python HTTP APIs. Read
[`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) first.

**Boundaries:** Framework-specific FastAPI / Starlette ASGI patterns live in
[fastapi-expert](../fastapi-expert/SKILL.md) and Django / DRF in
[django-expert](../django-expert/SKILL.md). Deep API threat
modeling (SSRF, CORS, CSP, rate limiting, OWASP API 2023) lives in
[python-api-security](../../08-security/python-api-security/SKILL.md);
AuthN/OAuth2/JWT/BOLA in
[python-auth-and-access-control](../../08-security/python-auth-and-access-control/SKILL.md);
internal exception privacy & logging in
[python-security-logging-and-errors](../../08-security/python-security-logging-and-errors/SKILL.md).

## 1. Resource Modeling, Verbs & Status Codes

- **URLs:** Plural, lowercase, kebab-case nouns (`/api/v1/billing-accounts/{account_id}/invoices`).
- **HTTP semantics:**
  - `GET` (safe, idempotent) → `200`
  - `POST` (create or non-idempotent action; support `Idempotency-Key` on mutations) → `201` + `Location` or `202` (async job)
  - `PUT` (full replace, idempotent) / `PATCH` (partial update via explicit optional fields) → `200`
  - `DELETE` (idempotent) → `204`
- **Auth by default:** Require authentication on routers by default; explicitly
  annotate public routes (`# public: health check` / dedicated unauthenticated
  router) so new endpoints cannot accidentally ship open.

## 2. Cursor Pagination, Bounded Inputs & DTO Projection

- Prefer **opaque cursor pagination** over `OFFSET` for large/mutable datasets.
- Enforce server-side bounds (`Annotated[int, Query(ge=1, le=100)] = 20`)
  to prevent OWASP API4 resource exhaustion and satisfy Ruff `B008`.
- Always declare explicit **request** (`extra="forbid"`) and **response**
  (`response_model=...`) Pydantic v2 schemas — never return raw ORM objects
  (prevents OWASP API3 property leakage).

```python
from typing import Annotated

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict

# Default-deny router: enforce authentication on every endpoint by default.
# FastAPI caches dependency results per request (use_cache=True), so injecting
# CurrentPrincipal in the endpoint reuses the router-level auth result once.
router = APIRouter(
    prefix="/api/v1/orders",
    tags=["orders"],
    dependencies=[Depends(require_auth)],
)

CurrentPrincipal = Annotated[Principal, Depends(require_auth)]


class OrderItemResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    status: str
    total_cents: int


class OrderPageResponse(BaseModel):
    items: list[OrderItemResponse]
    next_cursor: str | None = None


@router.get("", response_model=OrderPageResponse, summary="List tenant orders")
async def list_orders(
    principal: CurrentPrincipal,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    cursor: Annotated[str | None, Query(max_length=256)] = None,
) -> OrderPageResponse:
    # Delegate to tenant-scoped service using principal.tenant_id; never return raw ORM models.
    return OrderPageResponse(items=[], next_cursor=None)
```

## 3. RFC 9457 Problem Details & OpenAPI 3.1

- Return all 4xx/5xx errors as **RFC 9457** (`application/problem+json`,
  obsoleting RFC 7807) with `type`, `title`, `status`, `detail`, and `instance`
  correlation ID — **never** include stack traces, SQL errors, or internal file
  paths.
- Treat generated **OpenAPI 3.1** schemas (via FastAPI / `drf-spectacular`) as
  the single source of truth; document summaries, error responses, and examples
  on routes, and commit/diff OpenAPI snapshots in CI to catch breaking changes.

## 4. Versioning, Deprecation & GraphQL Hardening

- **URI major versioning (`/api/v1/`):** Never use query-parameter versioning
  (`?version=1`). Introduce `/api/v2/` only for breaking contract changes.
- **Deprecation headers:** Emit standard `Deprecation` (**RFC 9745**) and
  `Sunset` (**RFC 8594**) headers alongside `Link: <...>; rel="sunset"`.
- **GraphQL production baseline:** If exposing GraphQL (Strawberry/Ariadne),
  disable schema introspection in production, enforce query depth and complexity
  limits, and apply per-field authorization (never rely solely on root-query
  auth).

## References

- [REST Conventions, OpenAPI 3.1 & RFC 9457 Envelopes](references/rest-openapi-and-rfc9457.md)
- [Versioning, Deprecation Headers & Breaking-Change Checklist](references/versioning-and-breaking-changes.md)

---
_Provenance: Consolidated from `agent-skills-standard/common-api-design` (MIT) and `software-engineering-skills/api-designer`, `breaking-change-detector`, & `code-documenter` (MIT). See [SOURCES.md](../../../SOURCES.md)._
