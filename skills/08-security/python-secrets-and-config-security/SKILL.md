---
name: python-secrets-and-config-security
description: Secure configuration and secrets management for Python apps and CI/CD aligned with OWASP Top 10:2025 (A02, A04), OWASP ASVS 5.0.0 (V13), and NIST SSDF v1.1 (PS.1, PW.6). Covers pydantic-settings with SecretStr and lazy DI startup validation (no import-time side effects), container secrets_dir, OIDC cloud/Vault federation in CI, safe env-binding (never echoing secrets), 4-step zero-downtime secret rotation, and secret-leak response. Use when externalizing config, storing credentials, configuring Vault/AWS/GCP secret managers, or fixing leaked secrets.
metadata:
  category: 08-security
  python_baseline: ">=3.11"
  standards:
    - OWASP Top 10:2025 (A02, A04)
    - OWASP ASVS 5.0.0 (V13)
    - NIST SP 800-218 SSDF v1.1 (PS.1, PW.6)
---

# Python Secrets & Configuration Security

End-to-end secrets and configuration hygiene for Python services, local
development, containers, and CI/CD pipelines.

Read [`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) for shared operating rules.

## When NOT to Use

- **Repo-level GitHub secret scanning, push protection, Dependabot, or CODEOWNERS** — see
  [`python-supply-chain-security`](../python-supply-chain-security/SKILL.md).
- **PyPI Trusted Publishing release pipelines** — see
  [`python-release-pipeline`](../../../extensions/python-release-pipeline/SKILL.md).
- **Structured logging & PII redaction pipelines** — see
  [`python-security-logging-and-errors`](../python-security-logging-and-errors/SKILL.md).

## 0. Deployment-Tier Secrets Matrix (Proportionality Guide)

Choose secret storage proportional to your deployment environment — never force
HashiCorp Vault onto a single-service PaaS app, and never commit `.env` files
at any tier:

| Deployment Tier | Recommended Secret Delivery | Local / Prod Guardrail |
| --- | --- | --- |
| **Tier 1 — Local Development** | Gitignored `.env` loaded via `uv run --env-file .env` (commit `.env.example` with dummy values only) | Never bake `.env` into Docker images; keep `env_file=None` in prod `BaseSettings` |
| **Tier 2 — PaaS / Docker Compose / VPS** | Platform encrypted env vars or Docker tmpfs secret files mounted at `/run/secrets/<app>/` | Read via `SecretStr` + `secrets_dir` or Django `os.environ[...]`; rotate via dual keys (`SECRET_KEY_FALLBACKS`) |
| **Tier 3 — Enterprise / Multi-Service Cloud** | AWS Secrets Manager / GCP Secret Manager / HashiCorp Vault + **OIDC federation** | Dynamic short-lived DB credentials or 4-step dual-credential rotation; zero static CI keys |

## 1. Typed Settings with `SecretStr` & Lazy Startup Validation

1. **Always type secret fields as `pydantic.SecretStr` (or `SecretBytes`)** —
   never plain `str`. `SecretStr` masks values (`**********`) in `repr()`,
   exception tracebacks, and `model_dump()`, requiring an explicit
   `.get_secret_value()` call only at the exact client sink.
2. **Never instantiate `Settings()` or call `sys.exit(1)` at module import time.**
   Import-time side effects break pytest discovery, CLI `--help`, and tooling.
   Use a cached factory (`@lru_cache def get_settings()`) or explicit DI, and
   call `get_settings()` in the application's startup entrypoint (`lifespan` /
   `main()`) so missing config fails fast at boot.
3. **Never give secrets default values** in production schemas; `debug` must
   always default to `False`.
4. **Support container secret mounts safely:** Point `secrets_dir` at an
   app-dedicated mount (e.g., `/run/secrets/myapp`, only when that directory
   exists) so `extra="forbid"` catches secret-name typos without failing on
   unrelated files. If your runtime mounts a shared `/run/secrets` directory
   containing other services' secrets or Kubernetes `..data` metadata, set
   `extra="ignore"` (or filter via a custom `SecretsSettingsSource`).

> **Canonical Implementation:** Copy the tested `AppSettings` (`SecretStr`,
> `env_file=None`, `frozen=True`, app-dedicated `/run/secrets/myapp`, lazy
> `get_settings()`), FastAPI `lifespan` validation, and Django
> `SECRET_KEY_FALLBACKS` rotation recipe from
> [`references/pydantic-settings-and-secretstr.md`](references/pydantic-settings-and-secretstr.md).

## 2. CI/CD Secrets Hygiene & OIDC Federation

- **Prefer OIDC federation over static long-lived secrets:**
  - **AWS:** `aws-actions/configure-aws-credentials@<40-char-sha>` with
    `role-to-assume` + `permissions: { id-token: write }` (never static
    `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`).
  - **HashiCorp Vault:** JWT/OIDC auth method (`method: jwt`, `role: ...`) —
    never static root or long-lived `VAULT_TOKEN`.
  - **PyPI:** OIDC Trusted Publishers (see [`python-release-pipeline`](../../../extensions/python-release-pipeline/SKILL.md)).
- **Bind secrets strictly via `env:`**, never interpolated directly into `run:`
  via `${{ secrets.* }}` (prevents both secret exposure and shell injection),
  and **never `echo` secrets** in workflow logs.
- **Pin every action to a full 40-char commit SHA** and container images to
  version + digest (`@sha256:...`), never `:latest`.

```yaml
# GOOD: OIDC federation + env binding + SHA-pinned action (replace <40-char-sha>)
permissions:
  id-token: write
  contents: read

steps:
  - uses: aws-actions/configure-aws-credentials@<40-char-sha> # v4.x.y
    with:
      role-to-assume: ${{ vars.AWS_DEPLOY_ROLE_ARN }}
      aws-region: us-west-2
  - name: Run deployment with secret bound via env
    env:
      APP_API_KEY: ${{ secrets.APP_API_KEY }}
    run: |
      # Never echo "$APP_API_KEY"; pass directly to the process via environment
      uv run python -m myapp.deploy
```

- **Local Vault warning:** `vault server -dev` with `http://` and root token is
  **STRICTLY LOCAL DEV ONLY** — never use in staging or production.

## 3. Zero-Downtime Secret Rotation (Dual-Credential / 4-Step Protocol)

Never mutate a live database password *before* safely staging and verifying the
new credential — single-step rotation causes outages and lockout on partial
failure.

- **Preferred:** Dynamic short-lived database credentials (Vault DB secrets
  engine / AWS IAM RDS authentication).
- **Static DB credentials (AWS Secrets Manager 4-step protocol):**
  1. `createSecret`: Generate a new CSPRNG password (`secrets.token_urlsafe(32)`)
     and store under version stage `AWSPENDING` (keep `AWSCURRENT` live).
  2. `setSecret`: Update the alternate/dual DB user (or alternate credential slot)
     with `AWSPENDING`.
  3. `testSecret`: Authenticate to the DB using `AWSPENDING` to prove connectivity.
  4. `finishSecret`: Atomically promote `AWSPENDING` → `AWSCURRENT` (previous
     becomes `AWSPREVIOUS` until active pools drain).

## 4. Secret-Leak Incident Response

If a secret is ever committed, logged, or exposed:
1. **Revoke and rotate the credential FIRST** — assume immediate compromise.
2. **Audit access logs** for unauthorized use during the exposure window.
3. **Scrub git history only AFTER rotation** — history rewriting never un-leaks
   clones, forks, CI caches, or search-engine scrapes.
4. **Prevent recurrence:** Enable GitHub secret scanning + push protection + CI
   `gitleaks` backstop (see [`python-supply-chain-security`](../python-supply-chain-security/SKILL.md)).

## Anti-Patterns (Never Ship)

- **BAD — Plain `str` secrets in `BaseSettings`:** Leaks credentials in `repr()` / tracebacks.
- **BAD — Import-time `settings = Settings()` + `sys.exit(1)`:** Breaks tests and tooling.
- **BAD — `echo "API Key: ${{ secrets.API_KEY }}"`:** Prints secrets and introduces shell injection.
- **BAD — Static `AWS_ACCESS_KEY_ID` / `VAULT_TOKEN` / `:latest` images in CI.**
- **BAD — Single-step DB password rotation** without dual-credential staging.

## References

- [references/pydantic-settings-and-secretstr.md](references/pydantic-settings-and-secretstr.md)
- [references/vault-cloud-oidc-and-rotation.md](references/vault-cloud-oidc-and-rotation.md)

---

*License & Provenance: Distributed under the MIT License
([`LICENSES/MIT.txt`](../../../LICENSES/MIT.txt)). Consolidated and
security-remediated from `software-engineering-skills` (`python-configuration`
& `secrets-management`, MIT, Wesley Egberto), `agent-skills-standard`
(`python-security` & `common-git-collaboration`, MIT, Hoang Nguyen), and
`paldom/python-skills` (`python-supply-chain`, MIT, Paldom). Remediated SEC-10
(CI secret echo, static cloud/Vault tokens, single-step DB rotation), SEC-11
(`SecretStr`), and TC-02 (lazy startup factory). See
[`../../../SOURCES.md`](../../../SOURCES.md) and
[`../../../NOTICE`](../../../NOTICE).*
