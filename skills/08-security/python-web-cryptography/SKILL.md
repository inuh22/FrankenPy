---
name: python-web-cryptography
description: >-
  Applied Python web cryptography using pyca/cryptography, stdlib hmac/secrets,
  itsdangerous, and Django signing: Fernet and MultiFernet symmetric field
  encryption with key rotation, AESGCM authenticated encryption with CSPRNG
  96-bit nonces and AAD bound to tenant_id/record_id, HKDF subkey derivation,
  expiring signed tokens and URLs, inbound webhook HMAC-SHA256 verification
  with timestamp replay windows, and OWASP weak-crypto anti-patterns. Use when
  encrypting database columns, signing tokens or URLs, deriving subkeys, or
  verifying webhooks in Python web applications. Not for FIPS 140-3, CMVP,
  OpenSSL provider audits, or native wheel binary scans (use
  python-fips-140-3-audit).
metadata:
  category: 08-security
  python_baseline: ">=3.11"
  standards:
    - OWASP Top 10:2025 (A04)
    - OWASP ASVS 5.0.0 (V11)
---

# Python Web Cryptography (Encryption, Signing & Webhooks)

Apply safe, high-level, authenticated cryptography primitives in Python web
applications using `cryptography` (`pyca/cryptography`), stdlib `secrets`/`hmac`,
`itsdangerous`, and Django's `signing` module. Read
[`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) first.

**Boundaries:** FIPS 140-3 / CMVP compliance, OpenSSL FIPS providers, and
compiled wheel binary scanning live in
[python-fips-140-3-audit](../../../extensions/python-fips-140-3-audit/SKILL.md).
Password hashing (Argon2id), JWT/OAuth2, sessions, and CSRF live in
[python-auth-and-access-control](../python-auth-and-access-control/SKILL.md);
key storage and rotation architecture in
[python-secrets-and-config-security](../python-secrets-and-config-security/SKILL.md);
outbound SSRF and API transport controls in
[python-api-security](../python-api-security/SKILL.md).

## 1. Choose the Right Primitive

| Web Use Case | Recommended Primitive | Key Rule |
| --- | --- | --- |
| Simple encrypted DB column / token with rotation | `cryptography.fernet.Fernet` + `MultiFernet` | Store keys outside DB; prepend new key and call `.rotate()` |
| Authenticated encryption with record/tenant binding | `cryptography.hazmat.primitives.ciphers.aead.AESGCM` | Fresh `os.urandom(12)` nonce per write + AAD (`tenant_id:record_id`) |
| Signed expiring links (email verify, unsubscribe, downloads) | `itsdangerous.URLSafeTimedSerializer` or `django.core.signing.TimestampSigner` | Always pass a purpose-specific `salt` and enforce `max_age` |
| Deriving purpose-specific subkeys from a high-entropy master key | `HKDF(algorithm=hashes.SHA256(), ...)` | High-entropy input key material ONLY — never for user passwords |
| Inbound webhook authenticity + replay defense | `hmac.new(..., hashlib.sha256)` + `hmac.compare_digest` + timestamp window | Sign raw request bytes (`f"{ts}.{raw_body}"`), reject stale `ts` |
| User passwords | Argon2id (`argon2-cffi` / Django `Argon2PasswordHasher`) | Never encrypt passwords or hash them with bare SHA-256 / HKDF |
| Opaque tokens (sessions, CSRF, reset tokens) | `secrets.token_urlsafe(32)` | Never use `random` or `uuid.uuid4()` for security tokens |

## 2. Inbound Webhook HMAC-SHA256 + Timestamp Replay Verification

Always verify the signature over the **exact raw request body bytes** (never
re-serialized JSON) together with a Unix timestamp bounded to a short replay
window (e.g., ±300 seconds):

```python
import hashlib
import hmac
import time


def verify_webhook_signature(
    secret: bytes,
    timestamp_header: str,
    raw_body: bytes,
    signature_hex: str,
    *,
    max_skew_seconds: int = 300,
    now: float | None = None,
) -> bool:
    """Canonical HMAC-SHA256 webhook signature verifier over '<ts>.<raw_body>' with replay bounds."""
    if not secret or not timestamp_header or not signature_hex:
        return False
    if not (timestamp_header.isascii() and timestamp_header.isdigit()):
        return False
    timestamp = int(timestamp_header)

    current_time = time.time() if now is None else now
    if abs(current_time - timestamp) > max_skew_seconds:
        return False

    signed_payload = f"{timestamp}.".encode("ascii") + raw_body
    expected_bytes = hmac.new(secret, signed_payload, hashlib.sha256).hexdigest().encode("ascii")
    # Encode candidate as UTF-8 bytes so non-ASCII header values return False instead of TypeError.
    candidate_bytes = signature_hex.strip().lower().encode("utf-8")
    return hmac.compare_digest(expected_bytes, candidate_bytes)
```

## 3. OWASP Weak-Cryptography Anti-Patterns (Never Ship)

| Anti-Pattern | Why It Fails | Safe Replacement |
| --- | --- | --- |
| `AES-ECB` mode | Preserves plaintext block patterns | `Fernet` or `AESGCM` |
| Unauthenticated `AES-CBC` / `AES-CTR` | Vulnerable to padding-oracle & bit-flipping attacks | `AESGCM` (AEAD) or `Fernet` (Encrypt-then-MAC) |
| Static or reused AES-GCM nonce | Catastrophically recovers auth key & XORs plaintexts | Fresh `os.urandom(12)` per encryption; rotate key well before $2^{32}$ writes |
| `MD5` / `SHA-1` for signatures, tokens, or integrity | Collision / length-extension attacks | `HMAC-SHA256` / `SHA-256` |
| `random` module for tokens, nonces, or salts | Mersenne Twister is predictable | `secrets` / `os.urandom` |
| `==` on MACs, digests, or API keys | Timing side-channel | `hmac.compare_digest` |
| Hardcoded keys or keys committed in `.env`/settings | Compromise of repo compromises all ciphertexts | Secret store / KMS + `MultiFernet` or key-ID versioned `AESGCM` |

## References

- [Fernet/MultiFernet Rotation, AESGCM + AAD, Signed Tokens, HKDF & Webhooks](references/encryption-signing-and-webhooks.md)

---
_Provenance: Original FrankenPy contribution (MIT; Copyright (c) 2026 Juni (inuh22)). See [SOURCES.md](../../../SOURCES.md)._
