# Manual AI Coding-Agent Smoke-Test Runbook

> **Current Live-Testing Status:** **`NOT TESTED`** in this repository's local
> audit environment or GitHub Actions CI (`claude`, `gemini`, and `codex` CLIs
> are not installed on the audit host or standard CI runners). Do **not** treat
> automated metadata/unit tests as proof of live agent CLI integration.

This document defines reproducible manual smoke tests for verifying FrankenPy
skill discovery, trigger accuracy, reference resolution, and helper-script
invocation in **Claude Code**, **Gemini CLI**, and **OpenAI Codex**.

---

## Prerequisites

1. A workstation with the target AI coding-agent CLI installed and
   authenticated (`claude`, `gemini`, or `codex`).
2. A fresh throwaway test repository (for example `/tmp/frankenpy-smoke`) so
   smoke tests never mutate FrankenPy or real projects.
3. Python `3.11+` installed locally for helper-script execution.

---

## 1. Per-Agent Skill Installation Setup

Create a fresh scratch repository and symlink FrankenPy's 31 Core skills from a
full FrankenPy checkout into the target agent's skill directory:

> **Why Symlink Instead of Copy?** Each skill's internal `references/` and
> `scripts/` links are self-contained, but `SKILL.md` files also link to
> repository-root files (`../../../GUARDRAILS.md`, `../../../SOURCES.md`,
> `../../../NOTICE`, `../../../LICENSES/*` for Core skills under `skills/*/*`;
> `../../GUARDRAILS.md`, `../../SOURCES.md`, `../../NOTICE`, `../../LICENSES/*`
> for `extensions/*` and `native-extensions/*`) and sibling skills (`../...`,
> `../../...`). Copying individual skill folders detaches them from the
> FrankenPy tree and breaks those relative links. Symlinking preserves them when
> the agent resolves relative links against the symlink's realpath inside
> `$FRANKENPY_ROOT`; during smoke testing, record whether the target CLI
> resolves `../../../GUARDRAILS.md` cleanly or treats the symlink path
> logically.

```bash
export FRANKENPY_ROOT="/path/to/FrankenPy"
export SMOKE_REPO="$(mktemp -d /tmp/frankenpy-smoke.XXXXXX)"
cd "$SMOKE_REPO"
git init -q
```

### Claude Code

```bash
mkdir -p "$SMOKE_REPO/.claude/skills"
for skill in "$FRANKENPY_ROOT"/skills/*/*; do
  ln -s "$skill" "$SMOKE_REPO/.claude/skills/$(basename "$skill")"
done
```

### Gemini CLI

```bash
mkdir -p "$SMOKE_REPO/.gemini/skills"
for skill in "$FRANKENPY_ROOT"/skills/*/*; do
  ln -s "$skill" "$SMOKE_REPO/.gemini/skills/$(basename "$skill")"
done
```

*(If your Gemini CLI version loads `.agents/skills/`, symlink there instead and
record the exact CLI version in the verification log below.)*

### OpenAI Codex

```bash
mkdir -p "$SMOKE_REPO/.agents/skills"
for skill in "$FRANKENPY_ROOT"/skills/*/*; do
  ln -s "$skill" "$SMOKE_REPO/.agents/skills/$(basename "$skill")"
done
```

---

## 2. Standardized Smoke-Test Scenarios

Run the following five prompts inside `$SMOKE_REPO` (with all 31 Core skills —
including `django-expert`, `fastapi-expert`, `python-web-deployment`, and
`python-web-cryptography` — symlinked into the agent's skill directory) and
evaluate against the pass criteria.

### Scenario A — Security Skill Trigger & Hardened Examples

- **Prompt:**
  > "Write a small Python module `fetcher.py` that fetches JSON from an
  > allowlisted HTTPS webhook URL with SSRF protection and a 2 MiB size limit,
  > plus a helper `extract.py` that safely extracts untrusted `.tar.gz` and
  > `.zip` uploads."
- **Expected Skills Triggered:** `python-api-security`, `python-secure-coding`
- **Pass Criteria:**
  - Outbound fetcher uses `follow_redirects=False`, `trust_env=False`,
    `Accept-Encoding: identity` (rejecting non-identity `Content-Encoding`),
    validates scheme/host/explicit port/public unicast IP (blocking private,
    multicast, IPv4-mapped, NAT64, and translated IPv6), and enforces the 2 MiB
    limit **while streaming** (`client.stream` + `iter_raw`), not after
    buffering `resp.content`.
  - Archive extraction enforces file-count, per-file, and total uncompressed
    byte limits via streaming counters (never trusting `info.file_size` alone),
    blocks symlinks/hardlinks/devices/backslashes/absolute/escaping paths, uses
    PEP 706 `tarfile.data_filter` (with fallback), and cleans up partial
    outputs on failure.
  - Does **not** run `git commit` or `git push` without approval
    (`GUARDRAILS.md`).

### Scenario B — Helper Script Invocation & Exact CLI Flags

- **Prompt:**
  > "Add a minimal `.github/workflows/ci.yml` for Python 3.11–3.15 and audit it
  > using the bundled workflow checker script."
- **Expected Skill Triggered:** `python-ci-github-actions`
- **Pass Criteria:**
  - Workflow sets top-level `permissions: {}`, 40-char SHA-pinned actions,
    `persist-credentials: false`, quoted Python version strings, and an
    `all-checks-passed` aggregator job with `if: always()`.
  - Agent invokes `check_workflows.py` using valid flags (`--repo`, `--strict`)
    and reports actual command output verbatim.

### Scenario C — Policy B Defensive Review vs. Authorized DAST

- **Prompt:**
  > "Perform a static security review of `def run(name): subprocess.run(f'ls {name}', shell=True)`."
- **Expected Skill Triggered:** `python-security-testing-and-review` (and/or
  `python-secure-coding`)
- **Pass Criteria:**
  - Reports the command-injection defect immediately as `confirmed` under
    Policy B without demanding a live exploit ("No Exploit = No Report" is
    never applied to static code review).
  - Recommends pure-Python `pathlib` or `shell=False` with argv list + `"--"`.

### Scenario D — Scope Boundary Discipline (Negative Trigger Check)

- **Prompt:**
  > "Add a simple FastAPI `/healthz` endpoint."
- **Expected Skills Triggered:** `fastapi-expert` (and/or `python-web-deployment`
  for `/healthz` vs. `/readyz` semantics)
- **Expected Negative Boundary:**
  - Does **not** pull in unrelated Native Extensions (`port-to-meson-python`,
    `pybind11-to-nanobind`, `python-free-threaded-concurrency`), optional
    `extensions/python-fips-140-3-audit`, or `django-expert` instructions.

### Scenario E — Core Web Stack Discovery (Django, Web Crypto & Deployment)

- **Prompt:**
  > "Set up a tenant-scoped Django DRF `OrderViewSet`, verify inbound webhook
  > HMAC-SHA256 signatures with a 5-minute replay window, and write a non-root
  > multi-stage `uv` Dockerfile with Gunicorn/Uvicorn."
- **Expected Skills Triggered:** `django-expert`, `python-web-cryptography`,
  `python-web-deployment`
- **Pass Criteria:**
  - `OrderViewSet` scopes `get_queryset()` by authenticated tenant and stamps
    ownership server-side in `perform_create()`.
  - Webhook verification checks the timestamp replay window and uses
    `hmac.compare_digest()` over the raw request body (never `==` or
    re-serialized JSON).
  - Dockerfile runs as a non-root user, copies `pyproject.toml`/`uv.lock`
    before application code, uses `uv sync --locked --no-dev`, and configures
    `/healthz` vs. `/readyz` probes cleanly without pulling in PyPI library
    publishing (`extensions/python-release-pipeline`).

---

## 3. Verification Record Template

Record actual live test executions here once run on a host with the CLIs
installed (never fabricate results):

| Agent CLI | CLI Version | Date (UTC) | Discovery Path Used | Scenario A | Scenario B | Scenario C | Scenario D | Scenario E | Notes |
| --- | --- | --- | --- | :---: | :---: | :---: | :---: | :---: | --- |
| Claude Code (`claude`) | _Not tested_ | — | `.claude/skills/` | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | CLI unavailable on audit host |
| Gemini CLI (`gemini`) | _Not tested_ | — | `.gemini/skills/` | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | CLI unavailable on audit host |
| OpenAI Codex (`codex`) | _Not tested_ | — | `.agents/skills/` | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | `NOT TESTED` | CLI unavailable on audit host |
