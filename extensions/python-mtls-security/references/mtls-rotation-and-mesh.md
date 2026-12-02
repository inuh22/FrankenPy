# mTLS Certificate Rotation, Peer Identity Authorization, and Service Mesh Notes

## 1. Peer Identity Authorization (Authentication != Authorization)

A valid client certificate signed by your internal CA proves the caller is *some* workload in your cluster — it does **not** automatically mean that workload is allowed to call every endpoint. Always inspect the verified peer certificate's Subject Alternative Name (`subjectAltName` DNS/URI/SPIFFE ID) and check an explicit allowlist:

```python
from collections.abc import Iterable
from typing import Any


def extract_spiffe_uris(peer_cert: dict[str, Any]) -> list[str]:
    sans: Iterable[tuple[str, str]] = peer_cert.get("subjectAltName", ())
    return [val for kind, val in sans if kind == "URI" and val.startswith("spiffe://")]
```

## 2. Zero-Downtime Short-Lived Certificate Rotation

- Issue workload certificates with short TTLs (1–24 hours) via **cert-manager**, **HashiCorp Vault PKI**, or **SPIFFE/SPIRE**.
- Watch certificate file mtime / inode or reload on `SIGHUP` by constructing a fresh `ssl.SSLContext` and swapping the reference atomically (never mutate an in-use context mid-handshake).
- Store private keys with mode `0o600` on tmpfs/memory-backed volumes — never commit private keys to git or bake them into container images.

## 3. Service Mesh & SPIRE Production Checklist

- **SPIRE Server datastore:** Use managed PostgreSQL with TLS — **never** `sqlite3` or `KeyManager "memory"` in production (those are strictly local-dev examples).
- **Upstream CA:** Back intermediate CAs with Cloud KMS / HSM / Vault PKI rather than unencrypted disk keys.
- **Pin images by digest** (`@sha256:...`) and keep versions current (avoid stale tags like `spire-agent:1.8.0`).
- **FIPS 140-3 environments:** Verify OpenSSL FIPS provider and `truststore` integration using [python-fips-140-3-audit](../../python-fips-140-3-audit/SKILL.md).
