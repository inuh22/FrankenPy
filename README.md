# FrankenPy — Curated Python Engineering & Security Agent Skills

**Built from the best. Engineered as one. Secure by design.**

FrankenPy is a consolidated, non-overlapping collection of **41 specialized AI
coding-agent skills** (plus **11 independently audited read-only verification
scripts**) for modern **Python 3.11+** software engineering and application
security.

## Intended Audience

- **Python application & API engineers** building production services, CLIs,
  data pipelines, and background workers on Python **3.11–3.15**.
- **Library and native-extension maintainers** targeting `src/` layouts,
  PEP 561 typing, free-threaded CPython (`3.14t`), Limited API (`abi3`), and
  hardened GitHub Actions / PyPI OIDC releases.
- **Security engineers & code reviewers** enforcing OWASP Top 10:2025,
  OWASP API Top 10:2023, ASVS 5.0.0, NIST SP 800-63B-4, FIPS 140-3, and
  OWASP LLM/MCP controls.
- **Teams using AI coding agents** who want consistent, security-hardened,
  non-contradictory skill instructions instead of ad-hoc prompts.

## Core Design Principles

1. **Security as a first-class priority:** Every general engineering skill
   enforces secure defaults and links to dedicated Category 8 security owners.
   All known upstream security flaws (path-traversal `startswith`, SSRF/open
   redirects, timing-unsafe/fail-open API keys, Django BOLA, pickle task
   queues, unpinned CI actions, secret leaks) have been remediated.
2. **Modern Python 3.11+ baseline:** Targets Python 3.11+ (Python 3.10 reached
   EOL Oct 2026) and explicitly labels version-gated features (`3.12+`, `3.13+`,
   `3.14+`, `3.15+`).
3. **Clear security policies without contradictions:**
   - **Defensive Code Review / SAST vs. DAST/Pentest (Policy B):** Static code
     review reports every code-level defect (`confirmed` / `suspected` /
     `needs-verification`) and **never** applies *"No Exploit = No Report"*,
     which is strictly confined to authorized DAST/pentest triage.
   - **General AppSec vs. FIPS 140-3 (Policy C):** General web apps use
     Argon2id + `pyca/cryptography` AEAD; FIPS 140-3 regulated environments use
     PBKDF2-HMAC-SHA256+ and CMVP-validated system providers per NIST SP 800-132.
4. **Shared behavioral guardrails:** Every skill honors
   [GUARDRAILS.md](GUARDRAILS.md) (VCS clean-tree safety, read-only inspection,
   consent before heavy installs, never committing/pushing without approval).

---

## Complete 41-Skill Catalog

### Core Skills (`skills/` — 31 Skills across 8 Categories)

#### 01 — Fundamentals (`skills/01-fundamentals/`)
- [python-best-practices](skills/01-fundamentals/python-best-practices/SKILL.md) — Python 3.11+ coding standards, data modeling, Pydantic v2/SQLAlchemy 2.x idioms, docstrings, anti-patterns.
- [python-project-structure](skills/01-fundamentals/python-project-structure/SKILL.md) — `src/` layout, `__all__` public surfaces, private `_modules`, day-one scaffolding, repo health checks.
- [python-type-safety](skills/01-fundamentals/python-type-safety/SKILL.md) — 3.11+ typing, pinned CI checker selection/ratchet, PEP 561 `py.typed` & `.pyi` stubs (+ `check_py_typed.py`).

#### 02 — Architecture & Design (`skills/02-architecture/`)
- [python-architecture-and-design](skills/02-architecture/python-architecture-and-design/SKILL.md) — Pragmatic ports/adapters (`Protocol`), startup DI, DDD, deep modules, refactoring, ADRs.
- [python-api-design](skills/02-architecture/python-api-design/SKILL.md) — REST/GraphQL semantics, `/v1/` versioning, RFC 9745/8594 deprecation, cursor pagination, OpenAPI 3.1, RFC 9457.

#### 03 — Async & Concurrency (`skills/03-async/`)
- [python-async-concurrency](skills/03-async/python-async-concurrency/SKILL.md) — 3.11+ `TaskGroup`, bounded `Semaphore`/queues, `asyncio.timeout`, `to_thread` vs `ProcessPoolExecutor`, `aclosing`.
- [python-background-jobs](skills/03-async/python-background-jobs/SKILL.md) — Celery/Dramatiq/Arq, JSON-only serialization (no `pickle`), idempotency keys, transactional outbox, DLQs.
- [python-free-threaded-concurrency](skills/03-async/python-free-threaded-concurrency/SKILL.md) — PEP 703/779 no-GIL (`3.14t`) thread safety, extension declarations, `pytest-run-parallel`, TSan.

#### 04 — Testing & QA (`skills/04-testing/`)
- [python-pytest-and-tdd](skills/04-testing/python-pytest-and-tdd/SKILL.md) — Reliable pytest design & isolation, RED-GREEN-REFACTOR anti-slop discipline, API & security regression tests.
- [python-test-infrastructure](skills/04-testing/python-test-infrastructure/SKILL.md) — Single-source `pyproject.toml`, branch coverage + `fail_under`, Hypothesis, `mutmut`, 3.11–3.15 matrices (+ `check_test_config.py`).
- [python-code-review](skills/04-testing/python-code-review/SKILL.md) — Severity rubric (`CRITICAL`/`WARNING`/`NOTE`), silent Python bug checklist, Policy B security escalation.

#### 05 — Debugging, Error Handling & Observability (`skills/05-debugging-and-errors/`)
- [python-debugging](skills/05-debugging-and-errors/python-debugging/SKILL.md) — Iron Law root-cause protocol, competing hypotheses, `pdb`/`faulthandler`/`git bisect`, secret-safe env checks.
- [python-error-handling-and-resilience](skills/05-debugging-and-errors/python-error-handling-and-resilience/SKILL.md) — Exception hierarchies, `raise ... from`, `tenacity` backoff+jitter, idempotency keys, circuit breakers.
- [python-observability](skills/05-debugging-and-errors/python-observability/SKILL.md) — `structlog` JSON logging with default redaction, `ContextVar` correlation, bounded-cardinality Prometheus, OpenTelemetry.

#### 06 — Performance & Database Engineering (`skills/06-performance-and-data/`)
- [python-performance-engineering](skills/06-performance-and-data/python-performance-engineering/SKILL.md) — Measure-first profiling (`cProfile`, `py-spy`, `scalene`, `memray`, `tracemalloc`), bounded caches, load testing.
- [python-database-engineering](skills/06-performance-and-data/python-database-engineering/SKILL.md) — SQL/PostgreSQL, SQLAlchemy 2.x, Alembic zero-downtime migrations, `psycopg` 3, `asyncpg`, N+1 fixes, Redis.

#### 07 — Tooling, Packaging & CI/CD (`skills/07-tooling-and-packaging/`)
- [python-uv-and-packaging](skills/07-tooling-and-packaging/python-uv-and-packaging/SKILL.md) — `uv`, `uv_build`/`hatchling`, PEP 621/639/723/735/751, multi-stage Docker (+ `check_wheel.py`).
- [python-lint-and-precommit](skills/07-tooling-and-packaging/python-lint-and-precommit/SKILL.md) — Pinned Ruff (`"S"` enabled by default) & hardened `.pre-commit-config.yaml` (+ `check_ruff_config.py`, `check_precommit_config.py`).
- [python-ci-github-actions](skills/07-tooling-and-packaging/python-ci-github-actions/SKILL.md) — Hardened GitHub Actions (`permissions: {}`, 40-char SHA pins, `3.11`–`3.15` matrix, `all-checks-passed`) (+ `check_workflows.py`).
- [python-release-pipeline](skills/07-tooling-and-packaging/python-release-pipeline/SKILL.md) — Split `sdist -> wheels -> no-checkout OIDC publish`, `enable-cache: false`, PEP 740 attestations (+ `check_release_setup.py`).
- [python-agent-guardrails](skills/07-tooling-and-packaging/python-agent-guardrails/SKILL.md) — Four-layer coding-agent defense (`AGENTS.md`, `exit 2` hooks, pre-commit, CI/rulesets) (+ `check_guardrails.py`).

#### 08 — Security Engineering (`skills/08-security/`) — Priority Category
- [python-secure-coding](skills/08-security/python-secure-coding/SKILL.md) — OWASP 2025 A01/A05/A08 & ASVS 5.0; dedicated Secure File Handling/Zip Slip and Subprocess/Argument Injection sections.
- [python-api-security](skills/08-security/python-api-security/SKILL.md) — OWASP API Top 10:2023, hardened SSRF & open-redirect validation, CORS/CSP/HSTS, framework-accurate rate limiting.
- [python-auth-and-access-control](skills/08-security/python-auth-and-access-control/SKILL.md) — NIST SP 800-63B-4, Argon2id vs FIPS PBKDF2, PyJWT, RFC 9700 OAuth2+PKCE+BFF, constant-time checks, revalidation.
- [python-database-security](skills/08-security/python-database-security/SKILL.md) — Parameterized SQL, `psycopg.sql.Identifier` allowlists, `LIKE` escaping, PostgreSQL RLS (`SET LOCAL`), least-privilege roles, Redis ACL/TLS.
- [python-secrets-and-config-security](skills/08-security/python-secrets-and-config-security/SKILL.md) — `pydantic-settings` `SecretStr`, lazy `get_settings()`, `secrets_dir`, OIDC CI federation, 4-step rotation, rotate-first IR.
- [python-supply-chain-security](skills/08-security/python-supply-chain-security/SKILL.md) — OWASP A03:2025, `uv.lock`/PEP 751, Dependabot cooldowns, pinned `pip-audit`, CodeQL, SBOMs, PEP 740 (+ `check_supply_chain.py`).
- [python-crypto-and-fips-audit](skills/08-security/python-crypto-and-fips-audit/SKILL.md) — General AppSec vs FIPS 140-3, CBOM, weak-crypto & binary inspection, `truststore`, PQC FIPS 203–205 (+ `scan_crypto.py`).
- [python-security-logging-and-errors](skills/08-security/python-security-logging-and-errors/SKILL.md) — OWASP A09/A10:2025 & ASVS V16, authenticated provenance, recursive PII/secret redactor, fail-closed RFC 9457.
- [python-security-testing-and-review](skills/08-security/python-security-testing-and-review/SKILL.md) — Policy B (Defensive SAST/PR Review vs Authorized DAST/Pentest PoC triage `[DAST-AUTH-01]`), Ruff-S/Bandit/Semgrep/BOLA tests.
- [python-llm-and-mcp-security](skills/08-security/python-llm-and-mcp-security/SKILL.md) — OWASP LLM Top 10:2026 (Final) & OWASP MCP Top 10 (Beta), hardened Python tool boundary, `safetensors`, tenant-isolated RAG.

### Native Extensions Track (`native-extensions/` — 5 Skills, Apache-2.0)
- [port-to-meson-python](native-extensions/port-to-meson-python/SKILL.md)
- [port-to-scikit-build-core](native-extensions/port-to-scikit-build-core/SKILL.md)
- [port-to-python-limited-api](native-extensions/port-to-python-limited-api/SKILL.md)
- [port-to-torch-stable-abi](native-extensions/port-to-torch-stable-abi/SKILL.md) (+ `scripts/torch_target_version.py`)
- [pybind11-to-nanobind](native-extensions/pybind11-to-nanobind/SKILL.md)

### Optional & Supporting Extensions (`extensions/` — 5 Skills)
- [django-expert](extensions/django-expert/SKILL.md) — Hardened Django 5.x & DRF (BOLA, fail-closed `HasAPIKey`, `token_blacklist`, `validate_password`).
- [temporal-python-testing](extensions/temporal-python-testing/SKILL.md) — Temporal Python workflow time-skipping, mocking & replay testing.
- [python-cli-developer](extensions/python-cli-developer/SKILL.md) — Production Python CLIs (`argparse`, Click, Typer, Rich, `NO_COLOR`, lazy imports).
- [bash-defensive-patterns](extensions/bash-defensive-patterns/SKILL.md) — Defensive Bash wrapper/CI helper scripts (`set -Eeuo pipefail`, trap safety, `ShellCheck`).
- [python-mtls-security](extensions/python-mtls-security/SKILL.md) — Python mTLS (`ssl`, `httpx`, `uvicorn`, `truststore`) & production SPIFFE/mesh guidance.

---

## Supported AI Coding Agents & Installation

FrankenPy skills follow the standard `SKILL.md` YAML-frontmatter (`name`,
`description`) + `references/` + `scripts/` folder layout so they can be
discovered by skill-capable AI coding agents.

| AI Coding Agent | Typical Skill Directory | Format Status | Live CLI Verification |
| --- | --- | --- | --- |
| **Claude Code** | `.claude/skills/` (project) or `~/.claude/skills/` (user) | Frontmatter & layout verified | Not yet run in automated CI (manual smoke test required) |
| **Gemini CLI** | `.gemini/skills/` or `.agents/skills/` (project) | Frontmatter & layout verified | Not yet run in automated CI (manual smoke test required) |
| **OpenAI Codex** | `.agents/skills/` (project) or `~/.agents/skills/` (user) | Frontmatter & layout verified | Not yet run in automated CI (manual smoke test required) |
| **Other `SKILL.md`-compatible agents** | Agent-configured skills directory | Standard `SKILL.md` + relative links | Verify with your agent's skill loader |

> **Verification Note:** Automated checks in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)
> verify YAML frontmatter, directory structure, internal links, licensing
> consistency, helper-script read-only behavior, and Python security-example
> tests across Python `3.11`–`3.15`. Live end-to-end loading inside proprietary
> agent CLIs (`claude`, `gemini`, `codex`) is **not** automated in CI and must
> be validated manually using the runbook in
> [docs/AGENT_SMOKE_TESTS.md](docs/AGENT_SMOKE_TESTS.md).

### Installing Skills

**Recommended — Symlink from a full FrankenPy checkout** into your agent's
skills directory (for example `.agents/skills/` or `~/.claude/skills/`):

```bash
# Example: install all 31 Core skills into a project's .agents/skills/
mkdir -p .agents/skills
for skill in /path/to/FrankenPy/skills/*/*; do
  ln -s "$skill" ".agents/skills/$(basename "$skill")"
done
```

For Claude Code user-wide installation, replace `.agents/skills` with
`~/.claude/skills`. Opt in to `native-extensions/*` or `extensions/*`
individually when your project uses C/C++/CUDA bindings, Django, Temporal,
CLIs, Bash wrappers, or mTLS:

```bash
# Example: also enable Django and mTLS extensions
ln -s /path/to/FrankenPy/extensions/django-expert .agents/skills/django-expert
ln -s /path/to/FrankenPy/extensions/python-mtls-security .agents/skills/python-mtls-security
```

> **Symlinking vs. Copying — Relative Reference Behavior:**
> - **Within each skill directory:** Links to a skill's own `references/` and
>   `scripts/` subdirectories remain self-contained whether symlinked or copied.
> - **Symlinking from the FrankenPy checkout:** Relative links from `SKILL.md`
>   to repository-root files (`../../../GUARDRAILS.md`, `../../../SOURCES.md`,
>   `../../../NOTICE`, `../../../LICENSES/*`) and cross-skill links (`../...`,
>   `../../...`) resolve cleanly **when your agent resolves paths through the
>   symlink's real path inside the FrankenPy checkout**. If an agent resolves
>   paths logically relative to `.agents/skills/<skill-name>` instead of
>   following the symlink target first, those `../../../` links will not point to
>   the FrankenPy root.
> - **Copying individual skill directories:** Copying a single skill folder out
>   of FrankenPy detaches it from the repository tree, which **breaks** relative
>   links to `GUARDRAILS.md`, `SOURCES.md`, `NOTICE`, `LICENSES/*`, and other
>   FrankenPy skills. If you cannot use symlinks, vendor the full FrankenPy
>   repository (or copy `GUARDRAILS.md` alongside and update relative paths
>   locally).

---

## Usage Examples

### Example Prompts with an AI Coding Agent

Once installed, prompt your agent naturally — its skill loader matches the
relevant `SKILL.md` description:

- **Hardening an API endpoint:** *"Review our outbound webhook fetcher and file
  upload extractor using FrankenPy's `python-api-security` and
  `python-secure-coding` skills, and add regression tests."*
- **Auditing CI & supply-chain posture:** *"Audit this repository's GitHub
  Actions workflows, Ruff configuration, and supply-chain setup using
  `python-ci-github-actions`, `python-lint-and-precommit`, and
  `python-supply-chain-security`."*
- **Preparing a free-threaded build:** *"Check this package for shared mutable
  state and free-threaded `3.14t` readiness using
  `python-free-threaded-concurrency`."*

### Running the Bundled Read-Only Helper Scripts Directly

All 11 helper scripts are strictly read-only and can also be run directly from
the command line (Python 3.11+):

```bash
# Audit GitHub Actions workflow hardening in a target repository
python3 skills/07-tooling-and-packaging/python-ci-github-actions/scripts/check_workflows.py --repo /path/to/your-repo

# Audit Ruff and pre-commit configuration
python3 skills/07-tooling-and-packaging/python-lint-and-precommit/scripts/check_ruff_config.py --root /path/to/your-repo --strict
python3 skills/07-tooling-and-packaging/python-lint-and-precommit/scripts/check_precommit_config.py /path/to/your-repo/.pre-commit-config.yaml --strict

# Audit supply-chain hygiene (offline by default; add --github for read-only gh api checks)
python3 skills/08-security/python-supply-chain-security/scripts/check_supply_chain.py --root /path/to/your-repo --strict

# Audit pytest/coverage configuration and PEP 561 py.typed markers
python3 skills/04-testing/python-test-infrastructure/scripts/check_test_config.py --root /path/to/your-repo
python3 skills/01-fundamentals/python-type-safety/scripts/check_py_typed.py --root /path/to/your-repo

# Encode/decode PyTorch stable-ABI target version integers
python3 native-extensions/port-to-torch-stable-abi/scripts/torch_target_version.py encode 2.10

# Inspect ELF/Mach-O/PE binaries for cryptographic symbols (requires PEP 723 optional deps via uv)
uv run skills/08-security/python-crypto-and-fips-audit/scripts/scan_crypto.py /path/to/library.so
```

Run `--help` on any script under `skills/**/scripts/` or
`native-extensions/**/scripts/` for its exact flags (note that path flags follow
each script's upstream interface: `--root`, `--repo`, `--project-root`, or
positional `[path]`).

### Running FrankenPy's Own Test Suite

```bash
python3 -B -m unittest discover -s tests -v
```

---

## Supported Python Versions

FrankenPy targets **Python 3.11, 3.12, 3.13, 3.14, and 3.15** (Python 3.10
reached EOL in October 2026). All bundled Python code blocks and stdlib helper
scripts maintain Python 3.11+ compatibility, with newer features explicitly
labeled by minimum version (`3.12+`, `3.13+`, `3.14+`, `3.15+`). GitHub Actions
CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs the full
`unittest` suite across all five versions (`['3.11', '3.12', '3.13', '3.14', '3.15']`).

---

## Known Limitations

- **Live AI-agent CLI execution:** End-to-end prompt/trigger verification in
  `Claude Code`, `Gemini CLI`, and `OpenAI Codex` is not automated in CI
  because those CLIs are not available in standard CI runners; see
  [docs/AGENT_SMOKE_TESTS.md](docs/AGENT_SMOKE_TESTS.md) for the reproducible
  manual smoke-test runbook and current `NOT TESTED` record.
- **Optional binary-parser dependencies (`scan_crypto.py`):** Ten of the 11
  helper scripts use only the Python standard library.
  `skills/08-security/python-crypto-and-fips-audit/scripts/scan_crypto.py`
  declares PEP 723 inline dependencies (`pyelftools`, `macholib`, `pefile`) for
  ELF/Mach-O/PE inspection and requires `uv run` or an environment with those
  packages installed to scan compiled binaries.
- **GitHub Private Vulnerability Reporting enablement (`SECURITY.md`):**
  [SECURITY.md](SECURITY.md) directs private vulnerability reports to GitHub
  Security Advisories for `inuh22/FrankenPy`. Whether Private Vulnerability
  Reporting is currently enabled in GitHub repository settings has not been
  verified offline and must be confirmed by the repository maintainer before
  public release.
- **Documentation vs. legal advice:** Security, compliance (e.g., FIPS 140-3),
  and license/provenance documentation in this repository provide engineering
  guidance and transparent attribution records, not formal legal counsel or
  compliance certification.

---

## Security & Contributing

- **Security Policy:** To report a vulnerability privately, see
  [SECURITY.md](SECURITY.md).
- **Contributing:** See [CONTRIBUTING.md](CONTRIBUTING.md) for skill authoring
  standards, licensing/attribution rules, and local verification commands.

---

## Licensing & Third-Party Apache-2.0 Exceptions

**Copyright Ownership Scope:** The notice `Copyright (c) 2026 Juni (inuh22)` in root [LICENSE](LICENSE) and [NOTICE](NOTICE) applies **only** to original FrankenPy contributions, curation, security remediations, architecture, and documentation owned by `Juni (inuh22)`. Nothing in `LICENSE` or `NOTICE` claims ownership over third-party works.

**MIT Primary License Scope & Repository File Breakdown (`153` Files Total, excl. `.git`):** FrankenPy uses the **MIT License** ([LICENSE](LICENSE), [LICENSES/MIT.txt](LICENSES/MIT.txt)) as its primary license for its MIT-licensed files, which include **both** original FrankenPy work owned by `Juni (inuh22)` **and** incorporated or adapted third-party MIT-licensed material (third-party MIT portions remain owned by their respective copyright holders under their original copyright notices, years, and MIT terms preserved in [NOTICE](NOTICE)). Not all files on disk share the same license; the full repository breakdown is:

- **`101` baseline MIT collection files:** Root baseline docs (`LICENSE`, `README.md`, `NOTICE`, `SOURCES.md`), 16 Tier III pure-MIT skills, 16 cleared Tier II MIT skills, 3 MIT files in `python-uv-and-packaging`, and `python-release-pipeline/scripts/check_release_setup.py`.
- **`7` additional MIT governance, documentation, test, and CI files:** [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [docs/AGENT_SMOKE_TESTS.md](docs/AGENT_SMOKE_TESTS.md), [`.github/workflows/ci.yml`](.github/workflows/ci.yml), `tests/test_security_examples.py`, `tests/test_repo_integrity.py`, and `tests/test_helper_scripts.py` (original FrankenPy MIT contributions).
- **`41` Apache-2.0 exception files:** Governed by [LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt) (and [native-extensions/LICENSE](native-extensions/LICENSE) for `native-extensions/`), enumerated below.
- **`3` canonical license copies:** [LICENSES/MIT.txt](LICENSES/MIT.txt), [LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt), and [native-extensions/LICENSE](native-extensions/LICENSE).
- **`1` repository configuration file:** `.gitignore`.

**Non-Override Scope Rule:** Nothing in the root MIT [LICENSE](LICENSE) or [NOTICE](NOTICE) overrides or relicenses any third-party Apache-2.0 or MIT component. Full license texts are shipped in [LICENSES/MIT.txt](LICENSES/MIT.txt), [LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt), and [native-extensions/LICENSE](native-extensions/LICENSE).

### Files Governed by Apache License 2.0 (`41` Files Total)

1. **Confirmed Tier I Apache-2.0 Files (`37` files — adapted/verbatim from `tiran/agent-skills`, Christian Heimes):**
   - [GUARDRAILS.md](GUARDRAILS.md) (`1` file)
   - `native-extensions/*` (`22` files across all 5 native-extension skills, including `port-to-torch-stable-abi/scripts/torch_target_version.py`; accompanied by [native-extensions/LICENSE](native-extensions/LICENSE))
   - `skills/03-async/python-free-threaded-concurrency/*` (`5` files)
   - `skills/08-security/python-crypto-and-fips-audit/*` (`9` files, including `scripts/scan_crypto.py`)
2. **Conservatively Classified Tier II Apache-2.0 Files (`4` files — zero copied lines confirmed, conservatively distributed under Apache-2.0 pending any future legal clarification):**
   - `skills/07-tooling-and-packaging/python-uv-and-packaging/references/build-backends-and-metadata.md`
   - `skills/07-tooling-and-packaging/python-release-pipeline/SKILL.md`
   - `skills/07-tooling-and-packaging/python-release-pipeline/references/trusted-publishing-and-hardening.md`
   - `skills/07-tooling-and-packaging/python-release-pipeline/references/versioning-and-templates.md`

- **Third-Party Notices & Provenance:** See [NOTICE](NOTICE) and [SOURCES.md](SOURCES.md) for all preserved third-party copyright notices, verbatim MIT permission notice, pinned upstream commit SHAs, file-level distribution licenses, Apache-2.0 §4 modification records, and the historical clean-room decoupling record.
