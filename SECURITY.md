# Security Policy

## Scope

FrankenPy is a curated collection of AI coding-agent skills, reference
documentation, and read-only Python helper scripts. Security reports are welcome
for any defect in this repository that could lead to insecure generated code,
unsafe script execution, or supply-chain compromise, including:

- Insecure defaults, bypassable validation logic, or vulnerable code examples in
  any `SKILL.md` or `references/*.md` file (for example SSRF, path traversal,
  archive bombs, injection, broken authentication/authorization, or unsafe
  cryptography).
- Security defects in any bundled Python helper script (`scripts/*.py`), such as
  unexpected file writes, command/argument injection, path escapes, or unsafe
  parsing of untrusted inputs.
- Hardening gaps in repository CI workflows (`.github/workflows/`), such as
  unpinned actions, over-broad token permissions, or untrusted input
  interpolation.
- Accidental disclosure of credentials, tokens, or sensitive local paths.

## Supported Versions

Security fixes are maintained on the default `main` branch and included in the
next release.

| Branch / Release | Supported |
| --- | :---: |
| `main` (latest) | Yes |
| Older snapshots / forks | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues,
discussions, or pull requests.**

FrankenPy's intended private reporting channel is GitHub Private Vulnerability
Reporting:

- **Intended private disclosure URL:**
  https://github.com/inuh22/FrankenPy/security/advisories/new

> **Availability Notice:** Whether GitHub Private Vulnerability Reporting is
> currently enabled in repository settings for `inuh22/FrankenPy` has **not**
> been verified from this offline repository checkout and must be confirmed by
> the repository maintainer in GitHub (*Settings → Code security → Private
> vulnerability reporting*). No separate security email address is published at
> this time. If the advisory submission link is unavailable, do **not** post
> vulnerability or exploit details publicly; instead, wait for Private
> Vulnerability Reporting to be enabled or request a private channel from the
> maintainer (`inuh22`) without disclosing technical details in public issues.

Please include:

1. Affected file path(s) and line range(s) (or helper script name).
2. A clear technical description of the security flaw and realistic impact.
3. A minimal, safe reproduction (for example a local unit test, synthetic archive
   fixture, or mocked input). **Do not test against third-party systems or live
   infrastructure you do not own or have explicit authorization to test.**
4. A suggested remediation, if available.

## Response & Disclosure Process

- **Acknowledgment:** Maintainers aim to acknowledge private reports within
  **5 business days**.
- **Triage & Fix:** Confirmed vulnerabilities are prioritized, patched with
  regression tests where applicable, and verified before public disclosure.
- **Coordinated Disclosure:** Please allow reasonable time for a fix to be
  published before disclosing details publicly. Credit will be given in release
  notes if requested.

## Security Design Alignment

FrankenPy follows the same security policies it prescribes across its skills:

- **Policy B (Static Review vs. Authorized DAST):** Code-level defects are
  reported and fixed directly without requiring a live exploit against
  production targets.
- **Policy C (General AppSec vs. FIPS 140-3):** General application examples use
  modern primitives (Argon2id, `pyca/cryptography` AEAD in
  [python-web-cryptography](skills/08-security/python-web-cryptography/SKILL.md));
  FIPS-regulated guidance is kept explicitly scoped in
  [python-fips-140-3-audit](extensions/python-fips-140-3-audit/SKILL.md).
- **Operational Safety:** Bundled helper scripts are read-only by design and all
  skills honor [GUARDRAILS.md](GUARDRAILS.md).
