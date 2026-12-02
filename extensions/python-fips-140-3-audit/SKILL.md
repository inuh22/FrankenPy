---
name: python-fips-140-3-audit
description: Authoritative Python FIPS 140-3 / NIST compliance auditing and cryptography inventory across three distinct use cases — crypto inventory (CBOM), insecure/weak cryptography detection, and FIPS 140-3 assessment — for Python packages and any compiled C/C++/Go/Rust extensions. Explicitly separates General Application Security (Argon2id, pyca/cryptography AEAD) from FIPS 140-3 regulated requirements (CMVP-validated modules, PBKDF2, OS crypto-policies, truststore, binary inspection, PQC FIPS 203-205). Use when auditing packages/wheels for weak crypto or FIPS readiness, building CBOMs, or reviewing TLS/CA trust stores; for everyday web app encryption, signing, and webhook HMACs, use python-web-cryptography.
metadata:
  category: extensions
  python_baseline: ">=3.11"
  standards:
    - OWASP ASVS 5.0.0 (V11)
    - OWASP Top 10:2025 (A04)
    - FIPS 140-3 & NIST CMVP
    - NIST SP 800-131A Rev. 2 & SP 800-132
    - FIPS 203, 204, 205 (PQC)
---

# Python Cryptography & FIPS 140-3 Audit

Authoritative cryptographic implementation and audit guidance for Python
packages and compiled extensions.

> **Disclaimer:** This skill gathers evidence and assesses risk — **it does not
> certify FIPS compliance.** Only a live NIST CMVP validation makes a module
> validated. Always verify current certificate status against the live
> [NIST CMVP database](https://csrc.nist.gov/projects/cryptographic-module-validation-program).

Read [`../../GUARDRAILS.md`](../../GUARDRAILS.md) for shared operating rules.

## When NOT to Use

- **Everyday Python web application encryption, HMAC webhooks, field-level AEAD, and key rotation** — see
  [`python-web-cryptography`](../../skills/08-security/python-web-cryptography/SKILL.md).
- **Password policies, PyJWT, OAuth2/PKCE, or session handling** — see
  [`python-auth-and-access-control`](../../skills/08-security/python-auth-and-access-control/SKILL.md).
- **Service-to-service mutual TLS (mTLS) client/server setup** — see
  [`python-mtls-security`](../python-mtls-security/SKILL.md).
- **Secret storage and rotation** — see
  [`python-secrets-and-config-security`](../../skills/08-security/python-secrets-and-config-security/SKILL.md).

## Policy: General Application Security vs. FIPS 140-3 Environments

Always establish which regime governs the target before giving recommendations:

| Cryptographic Need | General Application Security (Default) | FIPS 140-3 Regulated Environment |
| --- | --- | --- |
| **Password hashing** | **Argon2id** (`argon2-cffi`, RFC 9106); fallback `bcrypt` (cost ≥ 12) | **PBKDF2-HMAC-SHA256+** (≥ 600,000 iterations, NIST SP 800-132) via CMVP-validated module *(Argon2/bcrypt are NOT FIPS-approved)* |
| **Symmetric encryption** | **AES-256-GCM** or **ChaCha20-Poly1305** via `pyca/cryptography` (unique nonce per key!) | **AES-GCM** (unique nonce) via **system CMVP-validated provider** *(ChaCha20-Poly1305 is NOT FIPS-approved)* |
| **Asymmetric signatures / KEM** | **Ed25519**, **ECDSA P-256**, or **RSA-PSS / RSA-OAEP** (≥ 2048/3072-bit) | **ECDSA P-256/P-384**, **RSA-PSS/OAEP**, or FIPS 203/204/205 PQC via validated module |
| **CSPRNG & constant-time compare** | `secrets` / `os.urandom` + `hmac.compare_digest` | Same (OS-backed CSPRNG + `hmac.compare_digest`) |
| **Crypto provider linkage** | `pyca/cryptography` PyPI wheel (bundles OpenSSL) | Distro rebuild or from-source build linked against **system validated OpenSSL/NSS/GnuTLS** (never bundled/static OpenSSL) |
| **CA trust store** | `ssl.create_default_context()` or `truststore` (OS roots) | OS trust store via `truststore` / `SSL_CERT_FILE` (flag bundled `certifi` / `webpki-roots` under system-integration class) |

## Three Use Cases (Scope First)

1. **Crypto Inventory (CBOM only):** Enumerate direct crypto algorithms,
   providers, linkage (`system`/`bundled`/`static`/`opaque`), CA stores, RNG,
   and TLS overrides. Merely calling `httpx`/`requests` with default HTTPS
   settings is **not** direct crypto use unless the package overrides
   `SSLContext`, `verify=False`, cipher lists, or bundles its own crypto.
2. **Insecure / Weak Crypto Review (Security lens — independent of FIPS):**
   Flag broken primitives and **insecure use of approved primitives**:
   AES-ECB (`modes.ECB`), RSA PKCS#1 v1.5 encryption (Bleichenbacher/Marvin —
   use OAEP/PSS), hand-rolled RSA/modexp (`pow(m, e, n)`), static/reused IVs
   and nonces, `random` for tokens/keys, `==` on secrets instead of
   `hmac.compare_digest`, disabled TLS verification (`verify=False`), weak
   hashes (`md5`/`sha1`) in security contexts, and weak key sizes.
3. **FIPS 140-3 Compliance Assessment:** Evaluate algorithm approval (refused:
   MD5/MD4/RIPEMD-160/3DES/RC4; restricted: SHA-1; non-approved: BLAKE2/3,
   ChaCha20-Poly1305, Argon2/bcrypt/scrypt, X25519/secp256k1 standalone),
   CMVP-validated module boundaries, provenance, OS `/etc/crypto-policies`,
   containers (Podman/CRI-O bind-mount host FIPS policy; stock Docker does not),
   and PQC (`X25519MLKEM768` hybrid is SP 800-56C / OpenSSL 3.5 FIPS-approvable
   where validated ML-KEM is used; `SecP256r1MLKEM768` in strict modes).

## Keep Three Finding Classes Strictly Distinct

1. **FIPS-140 algorithm / validated-module finding** — non-approved algorithm,
   weak parameter, or vendored/statically linked crypto outside the validated
   boundary.
2. **System integration / crypto-policy finding** — bundled CA roots
   (`certifi`, `webpki-roots`) or hardcoded TLS versions/ciphers overriding
   `/etc/crypto-policies`.
3. **Insecure use of an approved primitive (weak crypto)** — real vulnerability
   even on a FIPS-enforcing host (AES-ECB, PKCS#1 v1.5 encryption, static nonce,
   `random`, timing-unsafe `==`).

## Audit Workflow

1. **Scope & Provenance:** Record the exact artifact judged — PyPI wheel vs.
   distro rebuild vs. sdist, CA bundle, and CPython interpreter build (vanilla
   CPython builds ship bundled HACL\* hashes that can silently bypass OpenSSL
   FIPS enforcement on `hashlib.md5()`).
2. **Python Source Review (skip test-only negative fixtures unless shipped):**
   Run `uvx --from 'ruff==0.15.6' ruff check --select S .` (pin to your repo's
   Ruff version; plus `semgrep --config p/crypto` when available) and inspect:
   - `hashlib.(md5|sha1|new)` without `usedforsecurity=False` (note:
     `usedforsecurity=False` marks non-security checksums, though strict
     approved-only OpenSSL configs may still refuse MD5).
   - `modes.ECB`, `PKCS1v15`, `random.`, `verify=False`, `set_ciphers`,
     `ctypes` crypto loads, and problematic deps (`pycryptodome`, `pynacl`,
     `ecdsa`, `rsa`, `m2crypto`).
3. **Compiled-Extension & Binary Verification:** Source review misses statically
   compiled crypto (e.g., `cryptography`'s PyPI wheel bundles static OpenSSL).
   Inspect `.so`/`.pyd`/`.dylib` artifacts with the bundled cross-platform
   reader:
   ```bash
   # Recommended: uv resolves the pinned PEP 723 parser deps (pyelftools/macholib/pefile)
   uv run scripts/scan_crypto.py path/to/_ext.so
   # Direct python3 requires pyelftools, macholib, or pefile already installed in the active env:
   python3 scripts/scan_crypto.py path/to/_ext.so
   ```
   Also recommend [`wheel-crypto-scan`](https://github.com/EmilienM/wheel-crypto-scan)
   (Emilien Macchi, Red Hat, Apache-2.0) for bulk wheel scanning and
   [`check-payload`](https://github.com/openshift/check-payload) for Go/Rust
   binaries and container images. Report stripped static objects with zero
   symbols as **opaque (`needs human review`)**, never as "clean".
4. **Report Findings:** Group by the 3 finding classes with `file:line`
   evidence, implicated NIST/OWASP standard, artifact provenance, remediation,
   and explicit evidence-not-certification disclaimer.

## Anti-Patterns (Never Ship)

- **BAD — Treating a clean `wheel-crypto-scan` as "no weak crypto":** Binary FIPS scanners miss source-level misuse (AES-ECB, static nonces, `verify=False`, `==`).
- **BAD — Using `random` for tokens/nonces or `==` for MAC/secret comparison.**
- **BAD — Flagging test-only known-answer vectors in `tests/` as runtime crypto vulnerabilities.**
- **BAD — Claiming a package is "FIPS certified" without verifying built-wheel provenance and live CMVP module validation.**

## References & Helper Script

- [references/fips-primer.md](references/fips-primer.md)
- [references/weak-crypto.md](references/weak-crypto.md)
- [references/python-audit.md](references/python-audit.md)
- [references/native-crypto.md](references/native-crypto.md)
- [references/binary-inspection.md](references/binary-inspection.md)
- [references/trust-store.md](references/trust-store.md)
- [references/fips-140-3-and-openssl.md](references/fips-140-3-and-openssl.md)
- [`scripts/scan_crypto.py`](scripts/scan_crypto.py) — Read-only cross-format ELF/Mach-O/PE crypto evidence reader (Apache-2.0).

---
*SPDX-License-Identifier: Apache-2.0 — Provenance & Attribution: Adapted from `tiran/agent-skills` (`skills/crypto-fips-audit`, Apache-2.0, Copyright Christian Heimes; acknowledging Emilien Macchi / Red Hat `wheel-crypto-scan`, Red Hat / OpenShift `check-payload`, and `Quansight/torch-abi-audit`) with general AppSec context from `minhhh/agent-skills` (`security-audit-principles`, Apache-2.0, Copyright 2026 Mark Proctor). FrankenPy modifications (Apache-2.0 §4(b)): added upfront General AppSec vs. FIPS 140-3 Policy table, aligned guardrails link to FrankenPy `GUARDRAILS.md`, relocated as optional extension `extensions/python-fips-140-3-audit/` with pointer to `python-web-cryptography`, prioritized `uv run` PEP 723 invocation for `scan_crypto.py`, pinned concrete `uvx ruff` example, and hardened `scan_crypto.py` (pinned PEP 723 deps, regular-file & 8-byte `0xCAFEBABE` header guard, AWS-LC/Windows/macOS symbols & `-fips` banners, direct 32/64-bit `LC_SYMTAB` + lazy/upward dylib parsing, PE `errors="replace"` & delay-load imports, chunked `_scan_strings`, exit code `2` on missing optional deps). See [LICENSES/Apache-2.0.txt](../../LICENSES/Apache-2.0.txt), [NOTICE](../../NOTICE), and [SOURCES.md](../../SOURCES.md).*
