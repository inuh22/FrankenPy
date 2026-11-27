# Python Repository Health Audit Checklist

Use this checklist when onboarding onto or auditing an existing Python repository.

## 1. Layout & Packaging

- [ ] Uses `src/<package>/` layout (for installable libraries/CLIs) with explicit `__all__` on public modules.
- [ ] `pyproject.toml` declares `requires-python = ">=3.11"` (no EOL Python 3.8–3.10 targets unless formally justified).
- [ ] Committed lockfile exists (`uv.lock`, PEP 751 `pylock.toml`, or hash-pinned requirements).
- [ ] No legacy `setup.py` / `setup.cfg` duplication unless required for custom C extensions.

## 2. Static Analysis & Testing

- [ ] Pinned Ruff configuration in `pyproject.toml` (explicit `select` including `"S"` security rules).
- [ ] One pinned static type checker (`mypy` or `pyright`/`basedpyright`) runs in CI.
- [ ] `pytest` runs cleanly against installed package with branch coverage configured.
- [ ] No circular imports, unused dead modules, or import-time side effects.

## 3. Security & Supply-Chain Baseline

- [ ] `SECURITY.md` documents how to privately report vulnerabilities.
- [ ] No committed `.env`, API keys, private keys, or credentials in git history.
- [ ] Dependency vulnerabilities audited via `pip-audit` (standalone hyphenated PyPA tool, **not** `pip audit`).
- [ ] `.github/dependabot.yml` (with cooldown + groups) and CodeQL / CI secret scanning configured (see [python-supply-chain-security](../../../08-security/python-supply-chain-security/SKILL.md)).
- [ ] `.github/workflows/` pins all third-party actions to 40-char commit SHAs with least-privilege `permissions: {}`.
