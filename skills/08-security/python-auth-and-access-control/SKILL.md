---
name: python-auth-and-access-control
description: Hardened Python authentication, password security, JWT, OAuth2/OIDC, session management, and authorization (RBAC/ABAC/ownership) aligned with OWASP ASVS 5.0.0 (V6-V10), NIST SP 800-63B-4 (July 2025), and IETF RFC 9700 (Jan 2025). Covers Argon2id vs FIPS PBKDF2 password hashing, PyJWT algorithm/claim validation, OAuth2 Authorization Code + PKCE + BFF cookies, refresh-token rotation with reuse detection, session regeneration, constant-time API key checks, and transaction-time authorization revalidation. Use when implementing or reviewing auth flows, tokens, sessions, or access control in Python.
metadata:
  category: 08-security
  python_baseline: ">=3.11"
  standards:
    - OWASP ASVS 5.0.0 (V6, V7, V8, V9, V10)
    - OWASP Top 10:2025 (A01, A07)
    - NIST SP 800-63B-4 (Final, July 2025)
    - IETF RFC 9700 (OAuth 2.0 Security BCP, Jan 2025)
    - IETF RFC 8725 (JWT BCP)
---

# Python Authentication & Access Control

Defensive authentication (AuthN) and authorization (AuthZ) implementation
patterns in Python 3.11+, conforming to **OWASP ASVS 5.0.0 (V6–V10)**,
**NIST SP 800-63B-4**, and **IETF RFC 9700**.

Read [`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) for shared operating rules.

## When NOT to Use

- **General API security (SSRF, CORS, headers, rate limits)** — see
  [`python-api-security`](../python-api-security/SKILL.md).
- **Secret storage, `pydantic-settings`, or CI OIDC federation** — see
  [`python-secrets-and-config-security`](../python-secrets-and-config-security/SKILL.md).
- **FIPS 140-3 binary/module crypto auditing** — see
  [`python-crypto-and-fips-audit`](../python-crypto-and-fips-audit/SKILL.md).

## 1. Password Policy & Hashing (NIST SP 800-63B-4 & OWASP ASVS V6)

Follow **NIST SP 800-63B-4 (Final, July 2025)**:
- **Minimum length:** **≥ 15 characters** when password is the sole factor;
  **≥ 8 characters** when MFA is mandatory.
- **Maximum length & charset:** Support at least **64 characters**, spaces, and
  Unicode; allow paste and password managers.
- **No forced composition rules:** Do **not** mandate regex mixtures of
  uppercase/lowercase/digit/symbol (prohibited by SP 800-63B-4).
- **No periodic forced rotation:** Rotate only on evidence of compromise.
- **Breached-password screening:** Check new/changed passwords against known
  breached/common-password blocklists and contextual values (username/service name).
- **No account enumeration:** Return generic registration/reset responses
  (never `"Email already registered"` on unauthenticated endpoints).

### Hashing Algorithm Policy (General AppSec vs. FIPS 140-3)

- **General Applications (Non-FIPS Default):** Use **Argon2id** (`argon2-cffi`,
  RFC 9106). Fallback: `bcrypt` (cost ≥ 12, noting 72-byte truncation limit).
- **FIPS 140-3 Regulated Environments:** Argon2 and bcrypt are **not**
  FIPS-approved. Use **PBKDF2-HMAC-SHA256** (≥ 600,000 iterations, ≥ 128-bit
  random salt) via a CMVP-validated module (`hashlib.pbkdf2_hmac` on a
  FIPS-backed CPython or `pyca/cryptography` linked to system OpenSSL FIPS).
  See [`python-crypto-and-fips-audit`](../python-crypto-and-fips-audit/SKILL.md).

```python
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError

_HASHER = PasswordHasher()  # Argon2id with safe OWASP-aligned defaults
_MAX_PASSWORD_BYTES = 1024  # Prevent multi-MB Argon2 CPU/RAM DoS while allowing >=64-char passphrases


def hash_password(password: str) -> str:
    if len(password) < 15:
        raise ValueError("Password must be at least 15 characters (password-only auth)")
    if len(password.encode("utf-8")) > _MAX_PASSWORD_BYTES:
        raise ValueError(f"Password exceeds {_MAX_PASSWORD_BYTES}-byte limit")
    return _HASHER.hash(password)


def verify_password(stored_hash: str, candidate: str) -> bool:
    if not stored_hash or not candidate or len(candidate.encode("utf-8")) > _MAX_PASSWORD_BYTES:
        return False
    try:
        # VerificationError covers both VerifyMismatchError and InvalidHashError
        return _HASHER.verify(stored_hash, candidate)
    except VerificationError:
        return False


def needs_rehash(stored_hash: str) -> bool:
    """Call after a successful login to upgrade stored hashes when Argon2 parameters increase."""
    return _HASHER.check_needs_rehash(stored_hash)
```

## 2. Hardened JWT Validation (`PyJWT` / RFC 8725 / ASVS V9)

- Prefer asymmetric signatures (**`EdDSA`** or **`RS256`/`ES256`**) with JWKS
  key rotation (`kid` allowlist); if symmetric `HS256` is used, require ≥ 256-bit
  random secret.
- Keep access tokens short-lived (**5–15 minutes**).
- Always pass an explicit `algorithms=[...]` allowlist, `issuer`, `audience`,
  and `options={"require": ["exp", "iat", "sub", "jti"]}`. Never decode with
  `verify_signature=False` in auth paths.
- Never store JWTs in browser `localStorage` (XSS-accessible) or pass them in
  URL query strings.

```python
from datetime import datetime, timedelta, timezone
import uuid
import jwt

ALLOWED_ALGS: list[str] = ["EdDSA"]


def issue_access_token(
    *,
    subject: str,
    private_key_pem: bytes,
    issuer: str,
    audience: str,
    ttl_minutes: int = 15,
) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "iss": issuer,
        "aud": audience,
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(minutes=ttl_minutes),
        "jti": str(uuid.uuid4()),
    }
    return jwt.encode(payload, private_key_pem, algorithm="EdDSA")


def verify_access_token(
    token: str,
    *,
    public_key_pem: bytes,
    issuer: str,
    audience: str,
) -> dict[str, object]:
    return jwt.decode(
        token,
        public_key_pem,
        algorithms=ALLOWED_ALGS,
        issuer=issuer,
        audience=audience,
        options={"require": ["exp", "iat", "sub", "jti"]},
    )
```

## 3. OAuth 2.0 / OIDC & Refresh-Token Security (IETF RFC 9700 / ASVS V10)

- **Mandate Authorization Code + PKCE (`S256`)** for **all** clients (public and
  confidential). Never use Implicit Grant or Resource Owner Password Credentials
  (ROPC) — both deprecated by RFC 9700.
- Enforce **exact string matching** for `redirect_uri` (no wildcard subdomains).
- Verify `state` (CSRF protection) and OIDC `nonce` (replay protection) on every
  callback.
- **Never put tokens in redirect URL query strings** (`?token=...` leaks to
  browser history, proxy logs, and `Referer`). Use a Backend-for-Frontend (BFF)
  setting an `HttpOnly`, `Secure`, `SameSite=Lax` session cookie.
- **Refresh-token lifecycle:**
  - Store only a keyed digest (`hmac.new(pepper, token.encode(), "sha256").hexdigest()`)
    in the database, tagged with `user_id`, `family_id`, `expires_at`, and `revoked_at`.
  - **Rotate** refresh tokens on every use (single-use). If a previously rotated
    token is replayed (**reuse detection**), immediately revoke the entire
    `family_id` and force re-authentication.
  - Scope `/logout` revocation strictly to `WHERE token_hash = :h AND user_id = :current_user_id`.

## 4. Session Management & Constant-Time API Keys (ASVS V7 / V11)

- **Regenerate session identifiers on login and privilege changes** to prevent
  session fixation (CWE-384):
  - **Django:** `request.session.cycle_key()` (called automatically by `django.contrib.auth.login()`).
  - **FastAPI / Flask (server-side Redis sessions):** mint a fresh
    `secrets.token_urlsafe(32)` session ID, store server-side state, delete the
    old session key, and set `HttpOnly; Secure; SameSite=Lax` cookie attributes.
    *(Note: Flask's default client-side cookie `session` has no `session.regenerate()` method.)*
- **Constant-time API key comparison (fail-closed):**

```python
import hmac


def verify_api_key(provided: str | None, expected: str | None) -> bool:
    """Fail-closed, timing-safe API key verification."""
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))
```

## 5. Authorization, Ownership & Transaction-Time Revalidation (ASVS V8)

- **Separate AuthN from AuthZ:** Every protected endpoint verifies *who* the
  caller is (401 on failure) and *what* they may access (403/404 on failure).
- **Deny by default:** Map explicit permissions (`read:orders`, `write:orders`)
  or ABAC policies plus object-level ownership (`resource.owner_id == user.id`).
- **Transaction-Time Revalidation:** For high-impact state mutations or
  multi-connection revocation races, re-verify membership, permissions, and
  session/authority revision **inside the writer transaction** rather than
  relying on a stale connect-time or cached snapshot.
- **Scoped Privileged Capabilities:** Keep high-risk mint/restore/impersonation
  capabilities single-operation and non-reusable; never trust caller-supplied
  identity/role claims in request bodies or headers.

## Anti-Patterns (Never Ship)

- **BAD — OAuth token in URL:** `redirect(f"{FRONTEND_URL}/callback?token={access_token}")`.
- **BAD — Unpinned JWT verify:** `jwt.decode(token, key)` without explicit `algorithms`, `issuer`, `audience`.
- **BAD — Fail-open & timing-unsafe API key check:** `return api_key == settings.API_KEY` (`None == None` → `True`!).
- **BAD — Legacy composition regexes & account enumeration:** Requiring uppercase+digit+symbol or returning `"Email already registered"`.
- **BAD — Session fixation:** Setting `session["user_id"] = user.id` without rotating the session ID.

## References

- [references/jwt-oauth2-rfc9700-python.md](references/jwt-oauth2-rfc9700-python.md)
- [references/sessions-rbac-and-revalidation.md](references/sessions-rbac-and-revalidation.md)

---

*License & Provenance: Distributed under the MIT License
([`LICENSES/MIT.txt`](../../../LICENSES/MIT.txt)). Consolidated and rewritten in
Python from concepts in `software-engineering-skills`
(`auth-implementation-patterns`, MIT, Copyright (c) 2026 Wesley Egberto) and
`agent-skills-standard` (`common-security-standards`, MIT, Copyright (c) 2026
Hoang Nguyen); historical remediation provenance noted for `minhhh/agent-skills`
(`python-security-audit` & `security-audit-principles`, Apache-2.0, Copyright
2026 Mark Proctor, `mdproctor/cc-praxis`; independently authored with zero
retained Apache-2.0 expression). FrankenPy changes: remediated SEC-06
(fail-open/timing-unsafe API key), SEC-07 (NIST SP 800-63B-4 password policy &
enumeration), SEC-08 (JWT pinning & session fixation), and SEC-09 (OAuth2 URL
token leak, PKCE, refresh-token rotation & scoped logout). See
[`../../../SOURCES.md`](../../../SOURCES.md) and
[`../../../NOTICE`](../../../NOTICE).*
