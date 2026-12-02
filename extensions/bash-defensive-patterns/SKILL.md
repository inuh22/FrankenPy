---
name: bash-defensive-patterns
description: >-
  Supporting shell-scripting extension (separate from Python core) for
  production Bash helper and CI scripts: strict mode (set -Eeuo pipefail),
  safe trap cleanup without set -u crashes, variable quoting, NUL-delimited
  iteration, mktemp -d, ShellCheck compliance, and secret-safe handling. Use
  when writing or auditing shell/CI wrapper scripts.
---

# Bash Defensive Patterns (Supporting Extension)

Supporting skill for production Bash wrapper scripts, Docker entrypoints, and
CI helper scripts in Python repositories. Read
[`../../GUARDRAILS.md`](../../GUARDRAILS.md) first.

> **Prefer Python over Bash** once a script exceeds ~50 lines, parses JSON/YAML/TOML,
> or performs complex error handling.

## 1. Strict Mode & Safe `EXIT` Cleanup Trap (Bug-Fixed Under `set -u`)

Always initialize temporary-directory variables **before** registering `EXIT`
traps and guard cleanup with `${WORK_DIR:-}` + `--` so an early failure under
`set -u` never aborts inside the trap itself:

```bash
#!/usr/bin/env bash
set -Eeuo pipefail

WORK_DIR=""
cleanup() {
    if [[ -n "${WORK_DIR:-}" && -d "$WORK_DIR" ]]; then
        rm -rf -- "$WORK_DIR"
    fi
}
trap cleanup EXIT
trap 'printf "ERROR: command failed at line %s\n" "$LINENO" >&2' ERR

WORK_DIR="$(mktemp -d)"
```

*(Note: Never overwrite POSIX `$TMPDIR` with your own script-private temp dir;
use a distinct variable like `WORK_DIR` so child tools don't break.)*

## 2. Variable Quoting, Arrays & NUL-Safe Loops

- Always double-quote expansions (`"$src"`, `"$dst"`, `"${arr[@]}"`) and pass
  `--` before untrusted file arguments (`rm -rf -- "$dir"`, `cp -- "$a" "$b"`).
  Note that `--` alone does not protect `find` predicates or `cd -- "-"`
  (which jumps to `$OLDPWD`); prefix relative operands with `./` (e.g.
  `find "./${input_dir#./}" ...`, `cd -- "./$dir"`) when paths may begin with `-`.
- Require mandatory env vars cleanly: `: "${TARGET_ENV:?TARGET_ENV is required}"`.
- Read files/paths safely with NUL delimiters (`-print0` + `IFS= read -r -d ''`):
  ```bash
  while IFS= read -r -d '' file; do
      printf 'Found: %s\n' "$file"
  done < <(find "./${input_dir#./}" -maxdepth 1 -type f -print0)
  ```
- Prefer `printf '%s\n' "$val"` over `echo "$val"` (`echo` mangles flags like
  `-n` or `-e` and backslashes).
- Use `command -v tool >/dev/null 2>&1` instead of non-portable `which`.

## 3. Docker Entrypoints & PID-1 Signal Forwarding (`exec "$@"`)

In containerized Python web apps (see
[`python-web-deployment`](../../skills/07-tooling-and-packaging/python-web-deployment/SKILL.md)),
a shell `ENTRYPOINT` script running as PID 1 swallows `SIGTERM` unless it
replaces itself with the application server via `exec "$@"`:

```bash
#!/usr/bin/env bash
set -Eeuo pipefail

# Perform lightweight container setup here (never run multi-worker DB migrations on boot),
# then replace PID 1 with Gunicorn/Uvicorn so SIGTERM triggers graceful shutdown:
exec "$@"
```

## 4. Security Guardrails for Shell Scripts

- **NEVER `eval` untrusted strings** or interpolate untrusted GitHub Actions
  `${{ ... }}` expressions directly into bash code.
- **NEVER echo or log secrets** (`set -x` prints expanded secret variables to
  CI logs — never enable `set -x` when secrets are in scope; use presence-only
  checks such as `[ -n "${SECRET:-}" ] && printf 'SET\n' || printf 'UNSET\n'`).
- **Always run `shellcheck`** on every `.sh` file in pre-commit and CI.
- **Atomic writes:** Write to a sibling temp file created via `mktemp` in the
  same directory, then `mv -f -- "$tmp" "$target"`.

---
_Provenance: Adapted from `software-engineering-skills/plugins/devops/skills/bash-defensive-patterns` (MIT). FrankenPy fixes: resolved `TMPDIR` unset-variable trap bug under `set -u` (`L51`/`L171`), avoided clobbering `$TMPDIR`, added `--` option-injection separators, and added `set -x` / `eval` / secret-echo security guardrails. See [SOURCES.md](../../SOURCES.md)._
