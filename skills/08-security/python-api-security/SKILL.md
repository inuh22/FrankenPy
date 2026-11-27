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
import json
import socket
from typing import Any
from urllib.parse import urlparse

import httpx

ALLOWED_PORTS = frozenset({443})
MAX_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB
CHUNK_SIZE = 64 * 1024
_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.IPv6Network("64:ff9b:1::/48")
_IPV4_TRANSLATED = ipaddress.IPv6Network("::ffff:0:0:0/96")
_IPV4_COMPAT = ipaddress.IPv6Network("::/96")


def _is_public_unicast_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_global
        and not ip.is_multicast
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def _assert_global_ip(raw_ip: str) -> str:
    ip = ipaddress.ip_address(raw_ip)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip.sixtofour is not None and not _is_public_unicast_ip(ip.sixtofour):
            raise ValueError(f"Blocked non-public 6to4 IP address: {ip}")
        elif ip.teredo is not None and not all(_is_public_unicast_ip(addr) for addr in ip.teredo):
            raise ValueError(f"Blocked non-public Teredo IP address: {ip}")
        elif (
            ip in _NAT64_WELL_KNOWN
            or ip in _NAT64_LOCAL
            or ip in _IPV4_TRANSLATED
            or ip in _IPV4_COMPAT
        ):
            raise ValueError(f"Blocked NAT64 or translated IPv6 address: {ip}")
    if not _is_public_unicast_ip(ip):
        raise ValueError(f"Blocked non-global public IP address: {ip}")
    return str(ip)

def validate_outbound_url(url: str, allowed_hosts: frozenset[str] | None = None) -> tuple[str, list[str]]:
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Only https URLs with a valid hostname are permitted")
    if parsed.username or parsed.password:
        raise ValueError("Userinfo in URL is not permitted")
    port = 443 if parsed.port is None else parsed.port
    if port not in ALLOWED_PORTS:
        raise ValueError(f"Port {port} is not allowed")
    host = parsed.hostname.lower().rstrip(".")
    if allowed_hosts is not None and host not in allowed_hosts:
        raise ValueError(f"Host {host!r} not in allowlist")
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    resolved_ips = sorted({_assert_global_ip(info[4][0]) for info in infos})
    if not resolved_ips:
        raise ValueError("DNS resolution returned no addresses")
    return host, resolved_ips

def safe_fetch_json(
    url: str,
    allowed_hosts: frozenset[str],
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> Any:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    validate_outbound_url(url, allowed_hosts=allowed_hosts)
    buf = bytearray()
    with httpx.Client(
        follow_redirects=False,
        trust_env=False,
        timeout=httpx.Timeout(5.0, connect=2.0),
    ) as client:
        with client.stream("GET", url, headers={"Accept-Encoding": "identity"}) as resp:
            if not (200 <= resp.status_code < 300):
                resp.raise_for_status()
                raise ValueError(f"Unexpected HTTP status: {resp.status_code}")
            content_encoding = (resp.headers.get("Content-Encoding") or "").strip().lower()
            if content_encoding and content_encoding != "identity":
                raise ValueError(f"Unsupported Content-Encoding: {content_encoding!r}")
            raw_content_length = resp.headers.get("Content-Length")
            if raw_content_length is not None:
                try:
                    declared_size = int(raw_content_length.strip())
                except ValueError as exc:
                    raise ValueError("Invalid Content-Length header") from exc
                if declared_size < 0 or declared_size > max_bytes:
                    raise ValueError(f"Upstream response exceeds {max_bytes} byte limit")
            try:
                for chunk in resp.iter_raw(chunk_size=CHUNK_SIZE):
                    if len(buf) + len(chunk) > max_bytes:
                        raise ValueError(f"Upstream response exceeds {max_bytes} byte limit")
                    buf.extend(chunk)
            except Exception:
                buf.clear()
                raise
    return json.loads(buf)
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
    if not target or "\\" in target or any(ord(c) < 32 or ord(c) == 127 for c in target):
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
