# Sessions, RBAC/ABAC, Constant-Time Comparison, and Revalidation

## Session Lifecycle Hardening (OWASP ASVS 5.0 V7)

- Generate session IDs with at least 128 bits of entropy via `secrets.token_urlsafe(32)` — never `random`, UUIDv1/v4, or predictable counters.
- **Session rotation (anti-fixation):** Destroy the pre-authentication session and mint a brand-new session ID immediately upon login, MFA step-up, or privilege change.
- **Cookie attributes:** `HttpOnly=True`, `Secure=True`, `SameSite="lax"` (or `"strict"` for high-risk portals), and `__Host-` prefix when served over HTTPS on a single host (`Path=/`, no `Domain`).
- **Timeouts:** Enforce both idle timeout (e.g., 15–30 minutes) and absolute timeout (e.g., 8–24 hours).
- **Logout & password reset:** Delete server-side session state immediately and invalidate all other active sessions on password change or suspected compromise.

## Constant-Time Secret / API Key Verification

Never compare API keys, HMAC signatures, reset tokens, or webhook digests with `==`, and **always** fail closed if either side is empty or `None`:

```python
import hashlib
import hmac

def verify_api_key(presented_key: str | None, stored_sha256_hex: str | None) -> bool:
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
