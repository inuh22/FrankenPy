---
name: python-cli-developer
description: >-
  Optional CLI engineering extension for building production Python command-line
  tools (argparse, Click, Typer, Rich): command hierarchies, stdout vs stderr
  piping, TTY and NO_COLOR support, graceful SIGINT handling, non-interactive CI
  fallbacks, lazy-import startup tuning, and safe path/argument/subprocess
  handling. Use when designing or polishing Python CLIs.
---

# Python CLI Developer (3.11+)

Design fast, composable, scriptable Python command-line tools that behave well
for both humans and CI pipelines. Read
[`../../GUARDRAILS.md`](../../GUARDRAILS.md) first.

**Boundaries:** Safe path containment, subprocess argument injection (`--`),
and archive handling live in
[python-secure-coding](../../skills/08-security/python-secure-coding/SKILL.md);
packaging `[project.scripts]` entrypoints in
[python-uv-and-packaging](../../skills/07-tooling-and-packaging/python-uv-and-packaging/SKILL.md).

## 1. Library Selection

| Choice | Best For | Trade-Off |
|---|---|---|
| **`argparse`** (stdlib) | Zero-dependency admin/audit scripts, minimal container tools | Verbose for nested subcommands |
| **`Click`** | Complex multi-level CLIs, composable options, mature testing (`CliRunner`) | Decorator-based API |
| **`Typer`** | Type-annotated Python 3.11+ CLIs (built on Click + optional Rich) | Keep lazy imports so startup stays fast |

## 2. Core CLI UX & Scriptability Contracts

- **Separate `stdout` (data) from `stderr` (logs/progress/errors):** Piping
  `mycli list --format json | jq` must never be corrupted by spinners or status
  banners.
- **Support `--json` / `--format` (`StrEnum`)** for machine-readable output and
  predictable exit codes (`0` success, `1` domain/runtime error, `2` usage/CLI
  argument error, `130` `SIGINT` / Ctrl-C).
- **Honor TTY & `NO_COLOR`:** Detect `sys.stdout.isatty()`, disable ANSI color
  and prompts when `NO_COLOR` is set or output is piped, and offer `--yes` /
  `--non-interactive` flags for CI.
- **Keep startup fast with lazy imports:** Defer heavy imports (`httpx`,
  `pandas`, `pydantic`, `sqlalchemy`) inside subcommand handlers so `--help`
  and shell completion return in < 100 ms.
- **Never accept secrets on CLI flags (`--password`, `--token`):** Process
  arguments appear in `ps aux` and shell history — read secrets from stdin
  (`--token-stdin`), mounted files (`--token-file`), or environment variables.

```python
from enum import StrEnum
import json
import os
import sys
from typing import Annotated
import typer

app = typer.Typer(no_args_is_help=True)


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"


def color_enabled() -> bool:
    # Per https://no-color.org/: only a non-empty NO_COLOR value disables ANSI color.
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


@app.command()
def check(
    target: str,
    fmt: Annotated[OutputFormat, typer.Option("--format", "-f")] = OutputFormat.TEXT,
) -> None:
    """Validate target configuration and emit machine- or human-readable output."""
    # Lazy-import heavy domain modules inside the command handler
    if fmt is OutputFormat.JSON:
        sys.stdout.write(json.dumps({"target": target, "ok": True}) + "\n")
    else:
        sys.stdout.write(f"OK: {target}\n")
```

## 3. CLI Security Checklist

- Validate untrusted `--output` / file paths with `Path.is_relative_to()` when
  operating under a constrained root (see
  [python-secure-coding](../../skills/08-security/python-secure-coding/SKILL.md)).
- Always pass `--` before positional args when invoking external subprocesses
  with `shell=False`.
- Catch `KeyboardInterrupt` cleanly in the entrypoint (`sys.exit(130)`) without
  dumping noisy tracebacks or leaving partial output files (write atomically to
  a sibling temp file and `os.replace()`).

## References

- [Python CLI Architecture, Click/Typer Patterns & Testing](references/python-cli-patterns.md)

---
_Provenance: Python-first rewrite from `software-engineering-skills/plugins/devops/skills/cli-developer` (MIT; upstream author `Jeffallan`). Removed Node/Go boilerplate, modernized to Python 3.11+ (`StrEnum`, `X | None`), added `NO_COLOR`, lazy-import guidance, and secret-flag avoidance. See [SOURCES.md](../../SOURCES.md)._
