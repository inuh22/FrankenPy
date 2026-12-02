# JWT, OAuth 2.0 (RFC 9700), and Password Hashing in Python

## Password Storage Policy (NIST SP 800-63B-4 vs FIPS 140-3)

- **Password rules (NIST SP 800-63B-4, July 2025):** Minimum **15 characters** for password-only accounts (**8 characters** with MFA), support at least 64 characters including spaces and Unicode, **no composition rules**, **no periodic forced rotation** without compromise evidence, and check against breached password corpora.
- **General AppSec (non-FIPS):** Use **Argon2id** (`argon2-cffi`, OWASP baseline `time_cost=2, memory_cost=19456, parallelism=1` or stronger per server budget).
- **FIPS 140-3 Regulated Environments:** Argon2id is **not** FIPS-approved. Use **PBKDF2-HMAC-SHA256/SHA512** (`hashlib.pbkdf2_hmac` backed by the CMVP-validated OpenSSL FIPS provider, `>= 600_000` iterations for SHA-256, 16+ byte random salt from `secrets.token_bytes(16)`). See [python-fips-140-3-audit](../../../../extensions/python-fips-140-3-audit/SKILL.md).

## PyJWT Verification Checklist

Use `PyJWT` (avoid unmaintained `python-jose`). Always pin exact asymmetric or symmetric algorithms, require standard claims, and enforce `iss` and `aud`:

```python
import jwt
from jwt import InvalidTokenError

ALLOWED_ALGORITHMS = ["EdDSA"]  # or ["RS256"] / ["ES256"]; never ["none"] or mixed HS+RS

def verify_access_token(token: str, public_key: str, *, issuer: str, audience: str) -> dict:
    try:
        return jwt.decode(
            token,
            public_key,
            algorithms=ALLOWED_ALGORITHMS,
            issuer=issuer,
            audience=audience,
            options={"require": ["exp", "iat", "sub", "iss", "aud", "jti"]},
            leeway=30,
        )
    except InvalidTokenError as exc:
        raise PermissionError("Invalid or expired access token") from exc
```

Common JWT pitfalls to reject:
1. Algorithm confusion (accepting `HS256` with an RSA/EC public key as the HMAC secret).
2. Accepting `"alg": "none"` or trusting unverified `kid` / `jku` / `x5u` headers (fetch JWKS only from a pinned, allowlisted issuer URI).
3. Long-lived access tokens without revocation (keep access tokens `<= 15 minutes`).

## OAuth 2.0 Security Best Current Practice (RFC 9700)

1. **Authorization Code + PKCE (`S256`)** is mandatory for all public clients and recommended for confidential clients. Never use the deprecated Implicit (`response_type=token`) or ROPC (`grant_type=password`) grants.
2. **Exact `redirect_uri` matching** (no wildcards or open-redirect bounce endpoints).
3. **Browser-based apps:** Prefer the **Backend-for-Frontend (BFF)** pattern storing tokens server-side behind `HttpOnly; Secure; SameSite=Lax` (or `Strict`) cookies — never store bearer/refresh tokens in `localStorage` or `sessionStorage`.
4. **Refresh token rotation with reuse detection:** Store only a keyed HMAC-SHA256 digest (`hmac.new(pepper, token.encode(), "sha256").hexdigest()`) of every issued refresh token (unkeyed SHA-256 is acceptable only when tokens carry ≥ 256 bits of CSPRNG entropy) tied to a `token_family_id`. Each refresh atomically revokes the previous token and issues a new one. If an already-used token is presented again, immediately revoke the entire `token_family_id` and force re-authentication.
5. **Sender-constrained tokens:** Consider DPoP (RFC 9449) or mTLS-bound tokens (RFC 8705) for high-value APIs.
