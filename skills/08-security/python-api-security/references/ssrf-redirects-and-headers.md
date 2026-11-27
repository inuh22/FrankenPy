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

For high-security environments vulnerable to DNS rebinding (TOCTOU between `getaddrinfo` and connect), pair the check with an egress proxy (Envoy/Squid) or a custom `httpcore` network backend that connects directly to the validated IP while preserving TLS SNI and the `Host` header.

## Open-Redirect Hardening (CWE-601)

`urlparse(target).netloc == ""` alone is **not** sufficient: `"/\\evil.com"` and `"///evil.com"` both parse with empty `scheme` and `netloc`, yet browsers normalize them into external redirects.

```python
from urllib.parse import urlparse

def sanitize_redirect_path(target: str | None, fallback: str = "/") -> str:
    if not target:
        return fallback
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in target) or "\\" in target:
        return fallback
    candidate = target.strip()
    if not candidate.startswith("/") or candidate.startswith("//"):
        return fallback
    parsed = urlparse(candidate)
    if parsed.scheme or parsed.netloc:
        return fallback
    return candidate
```

## Baseline Security Headers Middleware

Set these headers on every HTTP response (and tune CSP to your frontend):

- `Strict-Transport-Security: max-age=63072000; includeSubDomains` (HTTPS only)
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` (strict default for JSON APIs)
- `Permissions-Policy: geolocation=(), microphone=(), camera=()`
- `Cache-Control: no-store` on authenticated/sensitive responses

## CORS Hardening

- **Never** combine `allow_origins=["*"]` with `allow_credentials=True` (and never blindly reflect `Origin` into `Access-Control-Allow-Origin`).
- Specify explicit trusted origins, methods, and headers from environment configuration.
