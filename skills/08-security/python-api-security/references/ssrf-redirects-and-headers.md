# SSRF Defense, Safe Redirects, CORS, and HTTP Security Headers

## SSRF Defense Pattern (OWASP A01:2025 / API7:2023)

Blocking `"localhost"` or `"127.0.0.1"` by string prefix fails against `0x7f000001`, `[::ffff:127.0.0.1]`, `169.254.169.254`, DNS rebinding, and HTTP `302` redirects to internal IPs.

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
    if not url or any(ord(ch) <= 32 or ord(ch) == 127 for ch in url):
        raise ValueError("URL must not contain control or whitespace characters")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Only https URLs with a valid hostname are permitted")
    if parsed.username or parsed.password or "@" in parsed.netloc:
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

For high-security environments vulnerable to DNS rebinding (TOCTOU between `getaddrinfo` and connect), pair the check with an egress proxy (Envoy/Squid) or a custom `httpcore` network backend that connects directly to the validated IP while preserving TLS SNI and the `Host` header.

### Async SSRF Defense (`asyncio` / FastAPI `httpx.AsyncClient`)

Inside `async def` FastAPI/Starlette routes, never call blocking `socket.getaddrinfo()` or sync `httpx.Client` directly on the event loop. Either offload `safe_fetch_json` via `await anyio.to_thread.run_sync(...)` or resolve DNS asynchronously via `loop.getaddrinfo(...)` and stream with `httpx.AsyncClient`:

```python
import asyncio
import json
import socket
from typing import Any
from urllib.parse import urlparse

import httpx


async def async_validate_outbound_url(
    url: str,
    allowed_hosts: frozenset[str] | None = None,
) -> tuple[str, list[str]]:
    if not url or any(ord(ch) <= 32 or ord(ch) == 127 for ch in url):
        raise ValueError("URL must not contain control or whitespace characters")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Only https URLs with a valid hostname are permitted")
    if parsed.username or parsed.password or "@" in parsed.netloc:
        raise ValueError("Userinfo in URL is not permitted")
    port = 443 if parsed.port is None else parsed.port
    if port not in ALLOWED_PORTS:
        raise ValueError(f"Port {port} is not allowed")
    host = parsed.hostname.lower().rstrip(".")
    if allowed_hosts is not None and host not in allowed_hosts:
        raise ValueError(f"Host {host!r} not in allowlist")
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    resolved_ips = sorted({_assert_global_ip(info[4][0]) for info in infos})
    if not resolved_ips:
        raise ValueError("DNS resolution returned no addresses")
    return host, resolved_ips


async def async_safe_fetch_json(
    url: str,
    allowed_hosts: frozenset[str],
    *,
    client: httpx.AsyncClient | None = None,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> Any:
    """Async SSRF-hardened JSON fetch; caller-supplied clients MUST use trust_env=False."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    if client is not None and getattr(client, "follow_redirects", False):
        raise ValueError("Passed httpx.AsyncClient must set follow_redirects=False")
    await async_validate_outbound_url(url, allowed_hosts=allowed_hosts)
    buf = bytearray()
    owns_client = client is None
    timeout = httpx.Timeout(5.0, connect=2.0)
    active_client = client or httpx.AsyncClient(
        follow_redirects=False,
        trust_env=False,
        timeout=timeout,
    )
    try:
        async with active_client.stream(
            "GET",
            url,
            headers={"Accept-Encoding": "identity"},
            follow_redirects=False,
            timeout=timeout,
        ) as resp:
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
                async for chunk in resp.aiter_raw(chunk_size=CHUNK_SIZE):
                    if len(buf) + len(chunk) > max_bytes:
                        raise ValueError(f"Upstream response exceeds {max_bytes} byte limit")
                    buf.extend(chunk)
            except Exception:
                buf.clear()
                raise
    finally:
        if owns_client:
            await active_client.aclose()
    return json.loads(buf)
```

## Open-Redirect Hardening (CWE-601)

`urlsplit(target).netloc == ""` alone is **not** sufficient: `"/\\evil.com"` and `"///evil.com"` both parse with empty `scheme` and `netloc`, yet browsers normalize them into external redirects. Keep a single validation predicate (`is_safe_relative_redirect`) and return a safe fallback path when invalid:

```python
from urllib.parse import urlsplit


def is_safe_relative_redirect(target: str) -> bool:
    if not target or "\\" in target or any(ord(ch) < 32 or ord(ch) == 127 for ch in target):
        return False
    if not target.startswith("/") or target.startswith("//"):
        return False
    parsed = urlsplit(target)
    return parsed.scheme == "" and parsed.netloc == ""


def sanitize_redirect_path(target: str | None, fallback: str = "/") -> str:
    if not target or any(ord(ch) < 32 or ord(ch) == 127 for ch in target):
        return fallback
    candidate = target.strip()
    return candidate if is_safe_relative_redirect(candidate) else fallback
```

## Baseline Security Headers & Pure ASGI Middleware

Choose the CSP profile that matches the response type:
- **Pure JSON APIs:** `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`
- **Server-rendered HTML / HTMX / SPA shells:** Use a per-request nonce (`default-src 'self'; script-src 'self' 'nonce-<random>'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`) — on Django 6.0+, use built-in `ContentSecurityPolicyMiddleware` + `SECURE_CSP` (on Django 5.2 LTS, use `django-csp`).
- Set `Strict-Transport-Security: max-age=63072000; includeSubDomains` (HTTPS only), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy: geolocation=(), microphone=(), camera=()`, and `Cache-Control: no-store` on authenticated/sensitive responses.

```python
from collections.abc import Awaitable, Callable
from typing import Any

Scope = dict[str, Any]
Message = dict[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

DEFAULT_API_SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"strict-transport-security", b"max-age=63072000; includeSubDomains"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"strict-origin-when-cross-origin"),
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
    (b"permissions-policy", b"geolocation=(), microphone=(), camera=()"),
)


class SecurityHeadersMiddleware:
    """Pure ASGI security-headers wrapper (no BaseHTTPMiddleware streaming overhead)."""

    def __init__(
        self,
        app: ASGIApp,
        headers: tuple[tuple[bytes, bytes], ...] = DEFAULT_API_SECURITY_HEADERS,
    ) -> None:
        self.app = app
        self.headers = headers

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                existing = list(message.get("headers", ()))
                present = {name.lower() for name, _ in existing}
                for name, value in self.headers:
                    if name not in present:
                        existing.append((name, value))
                message = {**message, "headers": existing}
            await send(message)

        await self.app(scope, receive, send_with_headers)
```

For pure ASGI request body-size capping (`MaxBodySizeMiddleware`), see
[`fastapi-expert`](../../../02-architecture/fastapi-expert/references/lifespan-dependencies-and-middleware.md).
For inbound webhook HMAC-SHA256 verification with replay protection, see
[`python-web-cryptography`](../../python-web-cryptography/SKILL.md).

## CORS & Multi-Worker Redis Rate Limiting (FastAPI)

- **Never** combine `allow_origins=["*"]` with `allow_credentials=True` (and never blindly reflect `Origin` into `Access-Control-Allow-Origin`).
- Register `CORSMiddleware` **after** inner middleware (Starlette LIFO ordering) so preflight and error responses still receive CORS headers.
- Back `slowapi` with Redis in multi-worker production so limits apply across all workers:

```python
import os
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address


def create_app(*, redis_url: str, cors_allowed_origins: str) -> FastAPI:
    """Build app lazily from validated settings (never read os.environ at import time)."""
    app = FastAPI()
    limiter = Limiter(
        key_func=get_remote_address,
        storage_uri=redis_url,
        default_limits=["120/minute"],
    )
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

    # SlowAPIMiddleware is required for default_limits to apply to undecorated routes.
    app.add_middleware(SlowAPIMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    origins = [origin.strip() for origin in cors_allowed_origins.split(",") if origin.strip()]
    if not origins or any(o == "*" or not o.startswith(("https://", "http://")) for o in origins):
        raise ValueError(
            "cors_allowed_origins must list explicit http(s) origins (never '*') when allow_credentials=True"
        )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"],
    )

    @app.post("/api/v1/auth/login")
    @limiter.limit("10/minute")
    async def login(request: Request) -> dict[str, str]:
        return {"status": "ok"}

    return app
```
