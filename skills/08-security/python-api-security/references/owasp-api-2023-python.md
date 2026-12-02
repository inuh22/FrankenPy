# OWASP API Security Top 10 (2023) — Python Implementation Checklist

| ID | Risk | Python / FastAPI / Django Concrete Control |
|---|---|---|
| **API1:2023** | Broken Object Level Authorization (BOLA) | Scope every ORM query by authenticated `owner_id`/`tenant_id` (`WHERE id = :id AND owner_id = :user_id`), never fetch-then-forget-to-check. See [python-auth-and-access-control](../../python-auth-and-access-control/SKILL.md). |
| **API2:2023** | Broken Authentication | Enforce Argon2id (or FIPS PBKDF2), PyJWT explicit `algorithms=[...]`, `iss`/`aud` verification, rate-limited auth endpoints, MFA for privileged flows. |
| **API3:2023** | Broken Object Property Level Authorization (BOPLA) | Separate input schemas (`extra="forbid"`) from ORM models and output DTOs (`response_model=UserPublic`). Never pass raw `request.json()` into `Model(**payload)` or expose `password_hash`/`is_admin`. |
| **API4:2023** | Unrestricted Resource Consumption | Cap pagination (`limit: int = Query(default=20, ge=1, le=100)`), body size (`Content-Length` + streaming cap), upload size, query timeouts, and per-user/IP rate limits. |
| **API5:2023** | Broken Function Level Authorization (BFLA) | Enforce explicit role/permission dependencies on every admin/internal router (`dependencies=[Depends(require_role("admin"))]`); deny by default. |
| **API6:2023** | Unrestricted Access to Sensitive Business Flows | Add idempotency keys, per-account velocity limits, step-up re-auth, and server-side state-machine guards on checkout, transfer, invite, and reset flows. |
| **API7:2023** | Server-Side Request Forgery (SSRF) | Validate scheme (`https` only), resolve DNS and block all non-global IPs (including IPv4-mapped IPv6), set `follow_redirects=False` (or revalidate every hop), and pair with an egress proxy or custom `httpcore` network backend when DNS-rebinding TOCTOU matters. |
| **API8:2023** | Security Misconfiguration | Explicit CORS allowlist (never `*` with `allow_credentials=True`), disable `/docs`/`/redoc`/`DEBUG` in production unless gated, set HSTS/CSP/`nosniff`, return RFC 9457 errors without stack traces. |
| **API9:2023** | Improper Inventory Management | Version APIs explicitly (`/api/v1/`), deprecate & sunset old versions (`Sunset` header), do not leave unauthenticated debug/shadow routes mounted. |
| **API10:2023** | Unsafe Consumption of APIs | Treat third-party API responses as untrusted input: validate with strict Pydantic schemas, enforce strict timeouts, circuit breakers, and size limits. |

## Strict Input/Output Schema Separation (API3)

```python
from pydantic import BaseModel, ConfigDict, EmailStr, Field

class UserUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: str = Field(min_length=1, max_length=80)
    email: EmailStr

class UserPublicResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    display_name: str
    # Sensitive fields (password_hash, is_admin, mfa_secret) omitted by design
```

## Framework-Accurate Rate Limiting

- **FastAPI / Starlette (ASGI):** Use `slowapi` (backed by Redis in multi-worker production) or an API gateway / reverse proxy limiter.
- **Flask (WSGI):** Use `Flask-Limiter` with Redis storage (`storage_uri="redis://..."`).
- **Django / DRF:** Use DRF `ScopedRateThrottle` / `UserRateThrottle` backed by Redis cache.
- Never trust raw `X-Forwarded-For` unless your reverse proxy is explicitly configured as a trusted hop (`ProxyHeadersMiddleware` / `trusted_hosts`).
