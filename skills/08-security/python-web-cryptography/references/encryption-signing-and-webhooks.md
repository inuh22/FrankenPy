# Applied Web Cryptography: `MultiFernet`, `AESGCM`, Signed Tokens, `HKDF` & Webhooks

## 1. Symmetric Field Encryption & Key Rotation (`Fernet` / `MultiFernet`)

`Fernet` uses AES-128-CBC + HMAC-SHA256 with a random IV and timestamp. Wrap a
list of keys (newest first) in `MultiFernet` to decrypt older ciphertexts while
encrypting and rotating to the active key without downtime:

```python
from cryptography.fernet import Fernet, MultiFernet


def build_fernet_ring(keys: list[bytes]) -> MultiFernet:
    """Create a MultiFernet key ring (newest key first)."""
    if not keys:
        raise ValueError("At least one Fernet key is required")
    return MultiFernet([Fernet(k) for k in keys])


def encrypt_secret_field(ring: MultiFernet, plaintext: str) -> bytes:
    return ring.encrypt(plaintext.encode("utf-8"))


def decrypt_secret_field(ring: MultiFernet, token: bytes, *, ttl: int | None = None) -> str:
    return ring.decrypt(token, ttl=ttl).decode("utf-8")


def rotate_secret_field(ring: MultiFernet, token: bytes) -> bytes:
    """Re-encrypt an existing ciphertext under the newest key in the ring."""
    return ring.rotate(token)
```

## 2. `AESGCM` Authenticated Encryption with Random 96-Bit Nonce & AAD

When you need AES-256-GCM or want to cryptographically bind a ciphertext to its
owning `tenant_id` and `record_id` (preventing cross-row ciphertext swapping in
a compromised database), use `AESGCM` with a fresh `os.urandom(12)` nonce and
associated authenticated data (AAD):

```python
import base64
import json
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_LEN = 12  # 96-bit standard GCM nonce


def _build_aad(tenant_id: str, record_id: str) -> bytes:
    # Canonical JSON array eliminates delimiter-collision ambiguity (e.g., '|' inside IDs).
    return json.dumps([tenant_id, record_id], separators=(",", ":")).encode("utf-8")


def encrypt_field_aesgcm(
    key: bytes,
    plaintext: bytes,
    *,
    tenant_id: str,
    record_id: str,
) -> str:
    """Encrypt bytes with AES-256-GCM and bind ciphertext to tenant_id + record_id via AAD."""
    if len(key) not in (16, 24, 32):
        raise ValueError("AESGCM key must be 128, 192, or 256 bits")
    nonce = os.urandom(NONCE_LEN)
    aad = _build_aad(tenant_id, record_id)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def decrypt_field_aesgcm(
    key: bytes,
    encoded: str,
    *,
    tenant_id: str,
    record_id: str,
) -> bytes:
    """Decrypt and authenticate ciphertext; raises InvalidTag on any tamper or AAD mismatch."""
    raw = base64.urlsafe_b64decode(encoded.encode("ascii"))
    if len(raw) <= NONCE_LEN:
        raise ValueError("Malformed ciphertext")
    nonce, ciphertext = raw[:NONCE_LEN], raw[NONCE_LEN:]
    aad = _build_aad(tenant_id, record_id)
    return AESGCM(key).decrypt(nonce, ciphertext, aad)
```

> **Key-rotation tip:** Prefix the encoded blob with a key version (e.g.,
> `v1:<b64>`) and include `key_version` in the AAD so keys can be rotated cleanly
> before approaching $2^{32}$ random-nonce encryptions under a single key.

## 3. Signed Expiring Tokens (`itsdangerous` & Django `TimestampSigner`)

Signed tokens provide **integrity + expiry** (not confidentiality — never place
secrets inside signed tokens). Always bind a distinct `salt` per feature so an
email-verification token can never be replayed as a password-reset token:

```python
# FastAPI / Flask / general Python (itsdangerous)
from itsdangerous import URLSafeTimedSerializer


def make_email_verify_token(secret_key: str, user_id: str) -> str:
    serializer = URLSafeTimedSerializer(secret_key, salt="email-verify-v1")
    return serializer.dumps({"sub": user_id})


def verify_email_verify_token(secret_key: str, token: str, *, max_age: int = 3600) -> str:
    serializer = URLSafeTimedSerializer(secret_key, salt="email-verify-v1")
    payload = serializer.loads(token, max_age=max_age)
    return str(payload["sub"])
```

```python
# Django built-in signing (uses SECRET_KEY + SECRET_KEY_FALLBACKS automatically)
from datetime import timedelta
from django.core.signing import TimestampSigner


def sign_download_grant(file_id: str) -> str:
    return TimestampSigner(salt="download-grant-v1").sign(file_id)


def verify_download_grant(signed_value: str) -> str:
    return TimestampSigner(salt="download-grant-v1").unsign(
        signed_value,
        max_age=timedelta(minutes=15),
    )
```

## 4. Subkey Derivation with `HKDF` (High-Entropy Master Keys Only)

Use `HKDF` with SHA-256 and a context-specific `info` label to derive separate
cryptographic keys (e.g., encryption vs. webhook signing) from one high-entropy
KMS/secret-store master key. Never pass user passwords into `HKDF` (use Argon2id):

```python
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def derive_subkey(master_key: bytes, *, purpose: str, salt: bytes, length: int = 32) -> bytes:
    """Derive a domain-separated subkey from high-entropy master_key material."""
    if len(master_key) < 32:
        raise ValueError("master_key must be at least 256 bits of high-entropy randomness")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=purpose.encode("utf-8"),
    )
    return hkdf.derive(master_key)
```

## 5. Inbound Webhook Verification & Idempotent Replay Defense

Use the single canonical `verify_webhook_signature()` implementation in
[`SKILL.md` §2](../SKILL.md) (strict ASCII Unix timestamp + skew window +
constant-time bytes `hmac.compare_digest` over `<ts>.<raw_body>`).

For high-value webhooks (billing, provisioning, account deletion), pair
signature verification with **event-ID deduplication** inside the replay window:
- Persist `provider_event_id` in a table with a `UNIQUE` constraint (or Redis
  `SET webhook:evt:<id> 1 NX EX <max_skew_seconds * 2>`) before executing side
  effects.
- Verify the signature on the **raw request bytes** (`await request.body()` in
  FastAPI or `request.body` in Django) before JSON decoding.
- Support dual-key rotation by checking `[current_secret, previous_secret]`
  during a bounded rotation window.
