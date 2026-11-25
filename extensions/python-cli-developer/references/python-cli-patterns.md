# Python CLI Architecture, Click/Typer Patterns, and Testing

## Exit Code Contract

| Exit Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Operational / domain / validation error |
| `2` | CLI usage / argument syntax error (`argparse` / Click default) |
| `130` | Terminated by `SIGINT` (Ctrl-C) |

## Atomic File Output & Secret Input Handling

- Write output files via a sibling temporary file in the target directory + `os.replace(tmp_path, target_path)` so interrupted commands never leave corrupted half-written files.
- Accept secrets from stdin (`--token-stdin`), a `0o600` file (`--token-file`), or an environment variable — never as a positional CLI argument or `--token VALUE` flag visible in process listings.

## Testing CLIs Deterministically (`CliRunner` & `tmp_path`)

```python
from typer.testing import CliRunner


def test_cli_json_output_clean_stdout(tmp_path) -> None:
    runner = CliRunner(mix_stderr=False)
    result = runner.invoke(app, ["check", str(tmp_path), "--format", "json"])
    assert result.exit_code == 0
    assert result.stdout.strip().startswith("{")
```

Verify both `stdout` (valid parseable JSON when `--format json` is passed) and `stderr` (error diagnostics without leaking secrets), plus `NO_COLOR=1` behavior.
