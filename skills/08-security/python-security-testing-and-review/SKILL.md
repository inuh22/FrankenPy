---
name: python-security-testing-and-review
description: Verifiable Python security auditing and testing across two explicitly separated modes — (1) Defensive Pre-Merge Code Review & SAST/SCA Auditing (Ruff S, Bandit, Semgrep, pip-audit, ASPM correlation) and (2) Authorized Local/Staging DAST, API Security Fuzzing (Hypothesis/Schemathesis), Stateful AuthZ/BOLA Pytest Suites, and Scoped Pentest PoC Triage. Enforces Policy B — "No Exploit = No Report" applies ONLY to live DAST/pentest triage and is strictly forbidden for dismissing defensive SAST or code-review findings. Use when running security reviews, wiring SAST/DAST, or writing security regression tests.
metadata:
  category: 08-security
  python_baseline: ">=3.11"
  standards:
    - OWASP Top 10:2025
    - OWASP API Security Top 10:2023
    - OWASP ASVS 5.0.0
    - NIST SP 800-218 SSDF v1.1 (PW.7, PW.8)
---

# Python Security Testing & Review

Verifiable security auditing and testing for Python applications, uniting
static code review with dynamic authorization testing while preserving strict
methodological boundaries.

Read [`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) for shared operating rules.

## When NOT to Use

- **General non-security PR code reviews** — see
  [`python-code-review`](../../04-testing/python-code-review/SKILL.md).
- **General pytest authoring or test-suite infrastructure** — see
  [`python-pytest-and-tdd`](../../04-testing/python-pytest-and-tdd/SKILL.md) and
  [`python-test-infrastructure`](../../04-testing/python-test-infrastructure/SKILL.md).
- **Cryptography / FIPS 140-3 binary auditing** — see
  [`python-fips-140-3-audit`](../../../extensions/python-fips-140-3-audit/SKILL.md).

## Mandatory Policy: Defensive Code Review vs. Penetration Testing

| Mode | Scope & Goal | Evidence Standard | Prohibited Practice |
| --- | --- | --- | --- |
| **Mode 1: Defensive SAST / PR Security Review** | Pre-merge & codebase audits catching code flaws, missing controls, and unsafe defaults *before* production. | Report every real weakness using evidence-qualified statuses: **`confirmed`**, **`suspected`**, or **`needs-verification`**. | **NEVER apply "No Exploit = No Report"** to dismiss unexploited SAST, design, or pre-merge code defects! |
| **Mode 2: Live DAST / Pentest Finding Triage** | Active testing of **authorized local/staging** replicas to verify exploitability and filter noisy scanner alerts. | Reproducible PoC (preconditions, exact request/payload, observed impact, CVSS-aligned severity) to separate confirmed exploits from scanner noise. | **NEVER scan production**, **NEVER self-authorize**, and **NEVER run uncapped scans** (`[DAST-AUTH-01]`). |

## Mode 1: Defensive Python Security Review & SAST/SCA

1. **Automated Static Baseline (pinned tool versions):**
   ```bash
   uv run ruff check --select S src/                      # fast Bandit-equivalent lint
   uvx --from 'bandit==1.9.4' bandit -r src/ -ll          # medium/high confidence AST scan (>=1.9.0 required for Python 3.14+)
   # Optional deeper taint/dataflow rules (when installed):
   # semgrep --config p/python --config p/owasp-top-ten --config p/crypto src/
   ```
   Pair with lockfile SCA (`pip-audit` via `uv export`, see
   [`python-supply-chain-security`](../python-supply-chain-security/SKILL.md)).
2. **Manual OWASP Top 10:2025 + API Top 10:2023 + ASVS 5.0.0 Pass:**
   - Static tools miss business logic, missing `@authorize` decorators, BOLA
     ownership omissions, race conditions, and misconfigured CORS/headers.
   - **Never equate clean SAST/SCA with authorization proof.**
3. **Structured Finding Output & Deduplication (ASPM discipline):**
   - Group duplicate instances of the same root cause into one finding listing
     all affected `file:line` sites.
   - Classify severity objectively: **CRITICAL** (remote RCE, SQLi, auth bypass,
     unauthenticated/cross-tenant data exposure, hardcoded prod secret),
     **HIGH** (authenticated privilege escalation, SSRF, path traversal, weak
     crypto), **MEDIUM** (defense-in-depth gap, missing header/rate limit),
     **LOW/NOTE** (hardening opportunity).
   - Provide an exact, concrete Python fix for every finding.

## Mode 2: Dynamic Security Testing, API Fuzzing & Stateful Pytest AuthZ

### 1. Stateful Pytest Security Regression Tests (Always Run in CI)
Every protected API route should have automated pytest tests using **synthetic
identities** (User A, User B, Admin, Anonymous) asserting:
- **401 Unauthenticated** when credentials are missing, malformed, or expired.
- **403 / 404 Cross-Tenant BOLA** when User A requests, updates, or deletes
  User B's resource ID.
- **403 BFLA** when a non-admin invokes an admin/privileged route.
- **BOPLA / Mass-Assignment Immutability** when a caller sends `{"is_admin": true, "role": "admin"}`
  in a profile-update payload (must be rejected with 422/400 and leave DB
  unchanged).
- **Concurrency/TOCTOU races** on coupon/balance/revocation endpoints.

### 2. Structured API Fuzzing (Local / Staging Only)
- Use **Hypothesis** / **Schemathesis** against the OpenAPI 3.1 schema to test
  malformed payloads, boundary types, 500-crash resistance, and authorization
  invariants. Wordlist discovery (`ffuf`) finds routes but does **not** replace
  schema-aware fuzzing.

### 3. Authorized DAST & Pentest PoC Triage (`[DAST-AUTH-01]`)
Before executing active DAST tools (OWASP ZAP, Nuclei, authenticated `curl`
probes):
- Require explicit target authorization (local/staging URL only — **never
  production**), finite `max-duration` / `max-depth` / request caps, and a stop
  condition. If authorization or bounds are missing, **stop active probing
  (`status: BLOCKED`)** and continue offline static review only.
- When triaging DAST scanner output, verify reachability and compensating
  controls before escalating, recording exact PoC preconditions, payload,
  response evidence, blast radius, and concrete code remediation.

## Anti-Patterns (Never Ship)

- **BAD — Applying "No Exploit = No Report" to a PR code review:** Silently ships missing auth checks, weak crypto, and latent injection bugs.
- **BAD — Treating green Bandit/Ruff-S as proof of secure authorization:** SAST cannot verify tenant isolation or RBAC policy enforcement.
- **BAD — Running ZAP/Nuclei/sqlmap against production or without explicit bounds.**
- **BAD — Severity inflation:** Marking a missing security header as Critical.

## References

- [references/sast-and-pr-security-review.md](references/sast-and-pr-security-review.md)
- [references/dast-fuzzing-and-poc-triage.md](references/dast-fuzzing-and-poc-triage.md)

---

*License & Provenance: Distributed under the MIT License
([`LICENSES/MIT.txt`](../../../LICENSES/MIT.txt)). Consolidated from
`agent-skills-standard` (`common-security-audit`, `common-dast-tooling`,
`common-exploit-verification`, `common-pentest-methodology`,
`quality-engineering-api-fuzz-testing`, `specialist-security-reviewer`,
`specialist-aspm-correlator`, `specialist-logic-hacker`, MIT, Copyright (c)
2026 Hoang Nguyen); historical provenance noted for `minhhh/agent-skills`
(`python-security-audit` & `security-audit-principles`, Apache-2.0, Copyright
2026 Mark Proctor, `mdproctor/cc-praxis`; independently authored with zero
retained Apache-2.0 expression). FrankenPy changes: enforced Policy B separating
Defensive SAST/PR Review from DAST/Pentest PoC triage, updated to OWASP
Top 10:2025 + ASVS 5.0.0, removed mobile reversing sections, and fixed
`pip-audit` invocation. See [`../../../SOURCES.md`](../../../SOURCES.md) and
[`../../../NOTICE`](../../../NOTICE).*
