# Sessions, RBAC/ABAC, Constant-Time Comparison, and Revalidation

## Session Lifecycle Hardening (OWASP ASVS 5.0 V7)

- Generate session IDs with at least 128 bits of entropy via `secrets.token_urlsafe(32)` — never `random`, UUIDv1/v4, or predictable counters.
- **Session rotation (anti-fixation):** Destroy the pre-authentication session and mint a brand-new session ID immediately upon login, MFA step-up, or privilege change.
- **Cookie attributes:** `HttpOnly=True`, `Secure=True`, `SameSite="lax"` (or `"strict"` for high-risk portals), and `__Host-` prefix when served over HTTPS on a single host (`Path=/`, no `Domain`).
- **Timeouts:** Enforce both idle timeout (e.g., 15–30 minutes) and absolute timeout (e.g., 8–24 hours).
- **Logout & password reset:** Delete server-side session state immediately and invalidate all other active sessions on password change or suspected compromise.

### FastAPI / Redis Server-Side Session Lifecycle (Rotation, Idle + Absolute TTL, Revoke-All)

```python
import json
import secrets
import time
from typing import Any

from fastapi import Response

SESSION_COOKIE_NAME = "__Host-session"
IDLE_TTL_SECONDS = 30 * 60       # 30 minutes idle timeout
ABSOLUTE_TTL_SECONDS = 12 * 3600  # 12 hours absolute timeout


async def create_rotated_session(
    redis: Any,
    response: Response,
    *,
    user_id: str,
    old_session_id: str | None = None,
) -> tuple[str, str]:
    """Destroy any pre-auth session, mint fresh session + CSRF tokens, and set __Host- cookie."""
    if old_session_id:
        await redis.delete(f"sess:{old_session_id}")
        await redis.srem(f"user_sessions:{user_id}", old_session_id)

    session_id = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    now = int(time.time())
    record = json.dumps(
        {
            "user_id": user_id,
            "csrf_token": csrf_token,
            "created_at": now,
            "expires_at": now + ABSOLUTE_TTL_SECONDS,
        }
    )
    await redis.set(f"sess:{session_id}", record, ex=IDLE_TTL_SECONDS)
    await redis.sadd(f"user_sessions:{user_id}", session_id)
    await redis.expire(f"user_sessions:{user_id}", ABSOLUTE_TTL_SECONDS)

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=session_id,
        httponly=True,
        secure=True,
        samesite="lax",
        path="/",
        max_age=ABSOLUTE_TTL_SECONDS,
    )
    return session_id, csrf_token


async def load_and_touch_session(redis: Any, session_id: str) -> dict[str, Any] | None:
    """Validate idle + absolute expiry and slide idle TTL without exceeding absolute cap."""
    raw = await redis.get(f"sess:{session_id}")
    if not raw:
        return None
    data: dict[str, Any] = json.loads(raw)
    remaining_absolute = int(data["expires_at"]) - int(time.time())
    if remaining_absolute <= 0:
        await redis.delete(f"sess:{session_id}")
        return None
    await redis.expire(f"sess:{session_id}", min(IDLE_TTL_SECONDS, remaining_absolute))
    return data


async def revoke_all_user_sessions(redis: Any, user_id: str) -> None:
    """Call on password change, reset, or compromise to invalidate every active session."""
    key = f"user_sessions:{user_id}"
    raw_session_ids = await redis.smembers(key)
    if raw_session_ids:
        # Handle both decode_responses=False (default bytes) and decode_responses=True (str)
        session_ids = [
            raw_sid.decode("utf-8") if isinstance(raw_sid, bytes) else raw_sid
            for raw_sid in raw_session_ids
        ]
        await redis.delete(*(f"sess:{sid}" for sid in session_ids))
    await redis.delete(key)
```

## Account Recovery, Email Verification, Login Timing Equalization & MFA

- **Single-use hashed reset & verification tokens:** Generate `raw_token = secrets.token_urlsafe(32)`, store only `hmac.new(pepper, raw_token.encode(), "sha256").hexdigest()` with a short TTL (15–30 minutes for password reset, ≤ 24 hours for email verification), mark `used_at` atomically on consumption, and revoke all existing user sessions upon password reset.
- **Prevent Host-header password-reset poisoning:** Build reset and verification links exclusively from a server-configured `settings.public_base_url` (e.g., `https://app.example.com`), **never** from `request.headers["Host"]` or `request.base_url`.
- **Login timing equalization & anti-enumeration:** Return identical generic error messages (`"Invalid credentials"`) and run a dummy Argon2id verification against a **valid PHC-formatted Argon2id hash** (generated once at startup via `PasswordHasher().hash(secrets.token_urlsafe(32))`, or a syntactically valid RFC 9106 PHC hash matching your live `m,t,p` parameters — never a malformed placeholder string that triggers fast `InvalidHashError` rejection):

```python
import hashlib
import hmac
import secrets

# Valid RFC 9106 PHC Argon2id hash (16-byte Base64 salt + 32-byte Base64 tag) matching live m,t,p;
# in production you may also compute once at app startup via PasswordHasher().hash(secrets.token_urlsafe(32)).
DUMMY_ARGON2_HASH = (
    "$argon2id$v=19$m=65536,t=3,p=4$"
    "MDEyMzQ1Njc4OWFiY2RlZg$"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)


def build_password_reset_url(public_base_url: str, raw_token: str) -> str:
    """Build reset link from trusted config (never from untrusted Host headers)."""
    base = public_base_url.rstrip("/")
    if not base.startswith("https://"):
        raise ValueError("public_base_url must use https://")
    return f"{base}/reset-password?token={raw_token}"


def hash_reset_token(pepper: bytes, raw_token: str) -> str:
    return hmac.new(pepper, raw_token.encode("utf-8"), hashlib.sha256).hexdigest()
```

- **Breached-password screening (HIBP k-anonymity):** Check new/reset passwords against Have I Been Pwned Pwned Passwords API by sending only the first **5 hex characters** of `hashlib.sha1(password.encode("utf-8")).hexdigest().upper()` and matching the remaining 35-char suffix locally (never send plaintext or full hashes over the network).
- **MFA & Passkeys:** Offer **WebAuthn / Passkeys** (`py_webauthn`) or **TOTP** (`pyotp`, storing encrypted TOTP secrets via `python-web-cryptography` and single-use hashed recovery codes; rate-limit OTP attempts strictly and reject replayed TOTP time steps).

## CSRF Protection for Cookie-Authenticated Routes (OWASP ASVS 5.0 V3)

Any state-changing endpoint (`POST`, `PUT`, `PATCH`, `DELETE`) authenticated by a browser session or BFF cookie must enforce CSRF checks. `SameSite=Lax` alone is defense-in-depth (it does not protect against compromised sibling subdomains or state-changing `GET`s):

- **Django:** Keep `CsrfViewMiddleware` enabled, set `CSRF_COOKIE_SECURE = True`, and declare exact `CSRF_TRUSTED_ORIGINS`.
- **FastAPI / Starlette / BFF:** Verify Fetch Metadata (`Sec-Fetch-Site` + exact `Origin` allowlist) **and** a server-bound Synchronizer Token (or signed Double-Submit Cookie) in constant time:

```python
import hmac

_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def verify_csrf_request(
    *,
    method: str,
    origin: str | None,
    sec_fetch_site: str | None,
    expected_token: str | None,
    provided_token: str | None,
    allowed_origins: frozenset[str],
) -> bool:
    """Fail-closed CSRF guard for cookie-authenticated state-changing requests."""
    if method.upper() in _SAFE_METHODS:
        return True
    if not allowed_origins:
        return False
    if sec_fetch_site is not None and sec_fetch_site.strip().lower() not in {"same-origin", "none"}:
        return False
    normalized_origin = (origin or "").strip().rstrip("/")
    if not normalized_origin or normalized_origin not in allowed_origins:
        return False
    if not expected_token or not provided_token:
        return False
    return hmac.compare_digest(
        provided_token.encode("utf-8"),
        expected_token.encode("utf-8"),
    )
```

## Constant-Time Secret / Stored API Key Hash Verification

Never compare API keys, HMAC signatures, reset tokens, or webhook digests with `==`, and **always** fail closed if either side is empty or `None`. Use `verify_stored_api_key_hash` when validating against a database-stored SHA-256 hex digest (or `verify_api_key` in `SKILL.md` for runtime-loaded static secrets):

```python
import hashlib
import hmac


def verify_stored_api_key_hash(presented_key: str | None, stored_sha256_hex: str | None) -> bool:
    """Fail-closed, timing-safe verification against a stored SHA-256 hex digest."""
    if not presented_key or not stored_sha256_hex:
        return False
    presented_digest = hashlib.sha256(presented_key.encode("utf-8")).hexdigest()
    return hmac.compare_digest(
        presented_digest.encode("ascii"),
        stored_sha256_hex.lower().encode("utf-8"),
    )
```

## Object-Level & Function-Level Authorization (BOLA / BFLA)

Enforce authorization **at the data-access boundary** and **deny by default**:

```python
from dataclasses import dataclass
from sqlalchemy import select
from sqlalchemy.orm import Session

@dataclass(frozen=True)
class Principal:
    user_id: str
    tenant_id: str
    roles: frozenset[str]

def get_order_for_principal(db: Session, principal: Principal, order_id: str):
    stmt = select(Order).where(
        Order.id == order_id,
        Order.tenant_id == principal.tenant_id,
    )
    if "billing_admin" not in principal.roles:
        stmt = stmt.where(Order.owner_id == principal.user_id)
    order = db.execute(stmt).scalar_one_or_none()
    if order is None:
        # Return 404 (not 403) when avoiding object-ID enumeration
        raise LookupError("Order not found")
    return order
```

## Transaction-Time Revalidation (Stale-Claim Defense)

JWTs are stateless snapshots — if a user is suspended, removed from an organization, or has their role downgraded, an unexpired access token remains cryptographically valid until `exp`.

For high-risk actions (payments, role changes, credential export, account deletion):
1. Re-query authoritative account status (`is_active`, `tenant_membership`, `role_version`) from the database or a short-TTL revocation store inside the same transaction.
2. Require step-up MFA or recent authentication (`auth_time` within 5 minutes) before executing irreversible security changes.
