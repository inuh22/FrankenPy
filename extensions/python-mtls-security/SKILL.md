---
name: python-mtls-security
description: >-
  Specialized security extension for mutual TLS (mTLS) in Python services:
  hardened ssl.create_default_context (TLS 1.2+/1.3, CERT_REQUIRED, hostname
  verification), httpx client-certificate auth, uvicorn/gunicorn mTLS servers,
  truststore OS CA integration, short-lived certificate rotation, and
  production service-mesh / cert-manager / SPIFFE overview. Use when configuring
  service-to-service mutual TLS, client certificate verification, or SPIFFE/mesh
  workload identity in Python.
---

# Python Mutual TLS (mTLS) Security

Configure mutually authenticated TLS for Python service-to-service traffic with
strict certificate verification, modern TLS floors, and zero-downtime
short-lived cert rotation. Read [`../../GUARDRAILS.md`](../../GUARDRAILS.md)
first.

**Boundaries:** General cryptography auditing, weak-cipher scanning, and FIPS
140-3 binary/module inspection live in
[python-fips-140-3-audit](../python-fips-140-3-audit/SKILL.md);
application-level OAuth2/JWT auth in
[python-auth-and-access-control](../../skills/08-security/python-auth-and-access-control/SKILL.md).

## 1. Python mTLS Client (`ssl` + `httpx`)

Always use `ssl.create_default_context()`, enforce `TLSVersion.TLSv1_2` or
`TLSv1_3` minimum, keep `check_hostname = True`, verify against an explicit CA
bundle (or OS trust store via `truststore`), and load the workload client cert
+ key:

```python
import ssl
from pathlib import Path
import httpx


def build_mtls_client(
    *,
    ca_bundle: Path,
    client_cert: Path,
    client_key: Path,
) -> httpx.Client:
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca_bundle))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    ctx.load_cert_chain(certfile=str(client_cert), keyfile=str(client_key))
    return httpx.Client(
        verify=ctx,
        timeout=httpx.Timeout(5.0, connect=2.0),
        follow_redirects=False,
        trust_env=False,
    )
```

For async ASGI services (FastAPI/Starlette), return `httpx.AsyncClient(verify=ctx, timeout=..., follow_redirects=False, trust_env=False)` scoped to application lifespan so the event loop never blocks.
Never disable verification (`verify=False`, `CERT_NONE`, `check_hostname=False`)
in production or staging. *(FIPS / RHEL crypto-policies note: on hosts governed
by `/etc/crypto-policies`, omit hardcoded `ctx.minimum_version` / cipher-list
overrides and rely on system defaults via `truststore`; see
[python-fips-140-3-audit](../python-fips-140-3-audit/SKILL.md).)*

## 2. Python mTLS Server (`ssl.Purpose.CLIENT_AUTH` / `uvicorn`)

When terminating mTLS directly in Python (or behind an Envoy/Nginx proxy that
forwards verified client identity headers exclusively over a trusted private
channel):

```python
import ssl
from pathlib import Path


def build_mtls_server_context(
    *,
    server_cert: Path,
    server_key: Path,
    client_ca_bundle: Path,
) -> ssl.SSLContext:
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=str(client_ca_bundle))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED  # reject any client without a valid CA-signed cert
    ctx.load_cert_chain(certfile=str(server_cert), keyfile=str(server_key))
    return ctx
```

With `uvicorn`: pass `--ssl-keyfile`, `--ssl-certfile`, `--ssl-ca-certs`, and
`--ssl-cert-reqs 2` (`ssl.CERT_REQUIRED`). Note that stock Uvicorn's ASGI scope
does not forward the TLS peer certificate dict to app handlers — to authorize
callers by client SAN/CN or SPIFFE URI, terminate mTLS at a trusted sidecar/proxy
(Envoy/Nginx) that strips and sets verified client-cert headers over a private
loopback/mesh hop, or use an ASGI server supporting the ASGI TLS extension
(e.g., Hypercorn). Always enforce an explicit caller allowlist (mTLS proves
identity, not authorization).

## 3. OS Trust Store (`truststore`) & Short-Lived Cert Rotation

- **Corporate / FIPS OS trust stores:** Prefer `truststore` (PEP-aligned OS
  trust store integration) over bundled `certifi` when running on managed Linux/
  macOS/Windows hosts with enterprise CAs or FIPS crypto-policies (see
  [python-fips-140-3-audit](../python-fips-140-3-audit/SKILL.md)).
- **Short-lived certs (hours, not years):** Automate rotation via **cert-manager**,
  **HashiCorp Vault PKI**, or **SPIFFE/SPIRE** (SVIDs), and reload `SSLContext`
  on file rotation without restarting workers.
- **Production vs Dev SPIRE/CA Warning:** Never deploy SPIRE with local
  `sqlite3`, in-memory `KeyManager "memory"`, or unencrypted disk CA keys in
  production — those settings are **strictly local dev/testing only**. In
  production use PostgreSQL-backed SPIRE with KMS/HSM upstream CA and current,
  digest-pinned container images (never stale `spire-agent:1.8.0` tags).

## References

- [mTLS Rotation, SAN Authorization & Service-Mesh Deployment Notes](references/mtls-rotation-and-mesh.md)

---
_License & Provenance: Distributed under the MIT License ([LICENSES/MIT.txt](../../LICENSES/MIT.txt)). Python-first security rewrite from `software-engineering-skills/plugins/devops/skills/mtls-configuration` (MIT) and `tiran_agent-skills/skills/crypto-fips-audit/reference/trust-store.md` (Apache-2.0, Copyright Christian Heimes; conceptual provenance only — independently authored under MIT). Added Python `ssl`/`httpx`/`uvicorn` mTLS code, `truststore` guidance, and production warnings against dev-only SPIRE `sqlite3`/`memory`/stale-image configs. See [SOURCES.md](../../SOURCES.md)._
