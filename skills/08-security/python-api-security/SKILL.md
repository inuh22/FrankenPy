---
name: python-api-security
description: Hardening Python web services and APIs (FastAPI, Starlette, Flask, Django DRF) against OWASP API Security Top 10:2023 (API1-API10), OWASP Top 10:2025 (A01, A02, A06), and OWASP ASVS 5.0.0 (V3, V4). Covers BOLA/BFLA authorization, BOPLA/DTO projection, hardened SSRF with DNS/IP/redirect validation, safe redirect checks, strict CORS, security headers, framework-accurate rate limiting, GraphQL hardening, and safe third-party API consumption. Use when securing HTTP endpoints, outbound HTTP clients, or reviewing Python API security.
metadata:
  category: 08-security
  python_baseline: ">=3.11"
  standards:
    - OWASP API Security Top 10:2023 (API1-API10)
    - OWASP Top 10:2025 (A01, A02, A06)
    - OWASP ASVS 5.0.0 (V3, V4)
---

# Python API Security

Defensive API security controls for Python web backends (FastAPI, Starlette,
Flask, Django/DRF). Applies **OWASP API Security Top 10:2023**, **OWASP Top
10:2025**, and **OWASP ASVS 5.0.0 (V3/V4)**.

Read [`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) for shared operating rules.

## When NOT to Use

- **REST URI conventions, OpenAPI 3.1 contracts, pagination ergonomics, or breaking changes** — see
  [`python-api-design`](../../02-architecture/python-api-design/SKILL.md).
- **Login, passwords, PyJWT, OAuth2/PKCE, sessions, or RBAC/ABAC policy design** — see
  [`python-auth-and-access-control`](../python-auth-and-access-control/SKILL.md).
- **SQL injection or PostgreSQL RLS** — see
  [`python-database-security`](../python-database-security/SKILL.md).
- **Error-response privacy & security audit logging** — see
  [`python-security-logging-and-errors`](../python-security-logging-and-errors/SKILL.md).

## 1. OWASP API Security Top 10:2023 Python Checklist

| ID | Risk | Required Python Control |
| --- | --- | --- |
| **API1** | Broken Object Level Authorization (BOLA / IDOR) | Scope **every** record query by `owner_id` / `tenant_id` from the authenticated server context (never raw `get(id)`). |
| **API2** | Broken Authentication | Delegate to [`python-auth-and-access-control`](../python-auth-and-access-control/SKILL.md); never accept bearer tokens in query strings. |
| **API3** | Broken Object Property Level Authorization (BOPLA) | Project responses through explicit Pydantic/DRF DTOs (never return raw ORM models); set `extra="forbid"` on write schemas to block mass assignment. |
| **API4** | Unrestricted Resource Consumption | Cap pagination (`limit <= 100`), request body size, timeouts, concurrency, and rate limits on auth and expensive endpoints. |
| **API5** | Broken Function Level Authorization (BFLA) | Enforce explicit role/permission guards on admin, batch, internal-alias, and legacy routes (deny by default). |
| **API6** | Unrestricted Access to Sensitive Business Flows | Enforce server-side state transitions, anti-automation throttles, and idempotency keys on checkout, OTP, and password reset. |
| **API7** | Server-Side Request Forgery (SSRF) | Parse URLs, allowlist `(scheme, host, port)`, disable redirects (`follow_redirects=False`), resolve DNS, and reject non-global IPs. |
| **API8** | Security Misconfiguration | `DEBUG=False` default, explicit CORS origin allowlist, HSTS/CSP/`nosniff`/`DENY`, no stack traces in responses. |
| **API9** | Improper Inventory Management | Disable/remove deprecated routes; keep OpenAPI inventory accurate; disable GraphQL introspection in production. |
| **API10** | Unsafe Consumption of APIs | Validate all third-party API responses through strict Pydantic schemas with bounded timeouts and response sizes. |

## 2. BOLA, BFLA & Mass-Assignment Defense (API1 / API3 / API5)

- Always query with both resource ID **and** authenticated principal/tenant:
  `select(Order).where(Order.id == order_id, Order.owner_id == current_user.id)`.
- Return `404 Not Found` (or consistent `403`) without leaking whether another
  tenant's ID exists.
- Enforce identical auth/rate-limit controls on alternate endpoints, batch
  routes, GraphQL resolvers, and legacy API versions.
- Never unpack `request.json()` directly into ORM constructors (`User(**body)`)
  or `setattr(obj, k, v)` loops without an explicit schema/field allowlist.

## 3. Hardened SSRF Prevention (OWASP A01:2025 / API7:2023)

Raw `url.startswith(ALLOWED_PREFIXES)` plus `requests.get(url)` is **bypassable**:
- `requests.get()` follows HTTP redirects by default (`allow_redirects=True`),
  allowing an allowlisted host's redirect to pivot to `169.254.169.254` or
  internal RFC1918 hosts.
- Missing trailing slashes allow `https://api.example.com.evil.test` or
  `https://api.example.com@169.254.169.254`.

```python
import ipaddress
import socket
from urllib.parse import urlsplit
import httpx

ALLOWED_HOSTS: frozenset[str] = frozenset({"api.example.com", "cdn.example.com"})


def _validate_public_url(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme != "https":
        raise ValueError("Only HTTPS URLs are allowed")
    if parsed.username or parsed.password:
        raise ValueError("Userinfo in URL is forbidden")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise PermissionError("Host not in allowlist")
    port = parsed.port or 443
    if port != 443:
        raise PermissionError("Non-standard port forbidden")

    # Resolve and verify every returned IP is globally routable (blocks RFC1918,
    # loopback, link-local 169.254.169.254, IPv6 ULA/mapped-IPv4, multicast).
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError("Host failed DNS resolution")
    for *_, sockaddr in infos:
        ip_obj = ipaddress.ip_address(sockaddr[0])
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
            ip_obj = ip_obj.ipv4_mapped
        if not ip_obj.is_global:
            raise PermissionError("Resolved IP is not globally routable")
    return url


def fetch_allowed_resource(url: str, *, max_bytes: int = 1_000_000) -> bytes:
    """Fetch an allowlisted HTTPS resource with redirects disabled and size cap."""
    safe_url = _validate_public_url(url)
    # GOOD: follow_redirects=False blocks redirect-to-internal SSRF pivots.
    with httpx.Client(timeout=5.0, follow_redirects=False) as client:
        with client.stream("GET", safe_url) as resp:
            resp.raise_for_status()
            chunks: list[bytes] = []
            total = 0
            for chunk in resp.iter_bytes():
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError("Response exceeds maximum size")
                chunks.append(chunk)
            return b"".join(chunks)
```

> **Defense in Depth:** Application-level DNS checks mitigate common SSRF but
> remain subject to DNS-rebinding TOCTOU unless paired with network egress
> policies, outbound proxies, and cloud IMDSv2 (hop limit = 1).

## 4. Safe Open-Redirect Validation (CWE-601)

Checking only `not parsed.netloc and not parsed.scheme` is **bypassed** by
`/\evil.com` and `///evil.com` (browsers normalize both to `https://evil.com`).

```python
from urllib.parse import urlsplit


def is_safe_relative_redirect(target: str) -> bool:
    """Allow strictly local relative paths starting with a single '/'."""
    if not target or "\\" in target or any(ord(c) < 32 for c in target):
        return False
    if not target.startswith("/") or target.startswith("//"):
        return False
    parsed = urlsplit(target)
    return parsed.scheme == "" and parsed.netloc == ""
```

In Django, prefer the built-in `django.utils.http.url_has_allowed_host_and_scheme()`.

## 5. CORS, Security Headers, Rate Limiting & GraphQL Hardening

- **CORS:** Never combine `allow_origins=["*"]` with `allow_credentials=True`
  (and never use wildcard `*` on authenticated APIs). Use an explicit origin
  allowlist loaded from configuration.
- **Security Headers:** Set `Strict-Transport-Security`,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: strict-origin-when-cross-origin`, and a strict
  `Content-Security-Policy` (e.g., `flask-talisman` for Flask, `django-csp` +
  `SecurityMiddleware` for Django, custom ASGI middleware for FastAPI/Starlette).
- **Framework-Accurate Rate Limiting** (backed by Redis in multi-worker prod):
  - **FastAPI / Starlette:** `slowapi` (or API gateway / reverse proxy limits).
  - **Flask:** `Flask-Limiter` (do **not** use `slowapi` on Flask).
  - **Django:** `django-ratelimit` or DRF `ScopedRateThrottle`.
- **GraphQL Production Hardening:** Disable introspection in production, enforce
  query depth & complexity limits, require auth/ownership in resolvers (not only
  at gateway level), and use request-scoped DataLoaders that preserve tenant scope.

## Anti-Patterns (Never Ship)

- **BAD — Prefix-only SSRF check:** `if url.startswith(ALLOWED_PREFIXES): requests.get(url)` (redirect & userinfo bypass).
- **BAD — Weak redirect check:** `return not parsed.netloc and not parsed.scheme` (bypassed by `/\evil.com`, `///evil.com`).
- **BAD — Wrong rate-limiter library:** Importing `slowapi` in a Flask app.
- **BAD — `DEBUG=True` default or `CORS(origins="*")` on authenticated APIs.**

## References

- [references/owasp-api-2023-python.md](references/owasp-api-2023-python.md)
- [references/ssrf-redirects-and-headers.md](references/ssrf-redirects-and-headers.md)

---

*License & Provenance: Distributed under the MIT License
([`LICENSES/MIT.txt`](../../../LICENSES/MIT.txt)). Consolidated and
security-remediated from `agent-skills-standard` (`common-owasp` &
`common-security-audit`, MIT, Copyright (c) 2026 Hoang Nguyen); historical
remediation provenance noted for `minhhh/agent-skills` (`python-security-audit`,
Apache-2.0, Copyright 2026 Mark Proctor, `mdproctor/cc-praxis`; independently
authored with zero retained Apache-2.0 expression). FrankenPy changes:
remediated SEC-02 (SSRF redirect/DNS/IP bypass & streaming size cap), SEC-03
(open-redirect backslash/triple-slash bypass), TC-07 (`slowapi` vs
`Flask-Limiter`), and updated taxonomy to OWASP Top 10:2025 + API Top 10:2023 +
ASVS 5.0.0. See [`../../../SOURCES.md`](../../../SOURCES.md) and
[`../../../NOTICE`](../../../NOTICE).*
