# Subprocess, Argument Injection, Deserialization, and XML/Template Hardening

## Subprocess & Argument Injection (CWE-78 / CWE-88)

Setting `shell=False` stops shell metacharacter injection (`;`, `|`, `$()`), **not** argument/option injection where an attacker passes `--upload-pack=...` or `-oProxyCommand=...` to a legitimate binary.

Defense in depth:
1. Prefer native Python libraries over shelling out whenever available.
2. Pass an explicit `list[str]` with `shell=False` and an explicit `timeout=`.
3. Resolve fixed binaries via `shutil.which()` or absolute paths.
4. Insert the end-of-options sentinel (`--` for POSIX tools; `--end-of-options <rev> --` for Git commands where `--` separates revisions from pathspecs) before any positional untrusted argument, **and** validate the argument with a strict allowlist regex rejecting leading `-`.
5. Sanitize `env=` (do not leak parent `os.environ` secrets to untrusted child processes).

```python
import re
import shutil
import subprocess
from pathlib import Path

# Allow standard branch/tag/SHA characters including internal hyphens, but never leading '-'.
SAFE_GIT_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")

def show_git_commit(repo_dir: Path, ref: str) -> str:
    if ref.startswith("-") or ".." in ref or "@{" in ref or not SAFE_GIT_REF.fullmatch(ref):
        raise ValueError("Invalid git ref")
    git_bin = shutil.which("git")
    if git_bin is None:
        raise FileNotFoundError("git binary not found")
    proc = subprocess.run(
        [git_bin, "-C", str(repo_dir.resolve()), "show", "--stat", "--end-of-options", ref, "--"],
        shell=False,
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )
    return proc.stdout
```

## Deserialization & Code Execution (CWE-502 / CWE-94)

| Unsafe API | Risk | Safe Replacement |
|---|---|---|
| `pickle.loads` / `shelve` / `marshal` / `dill` / `joblib.load` | Arbitrary code execution via `__reduce__` | `json`, Pydantic v2 (`model_validate_json`), `safetensors` for ML weights |
| `yaml.load(data)` / `yaml.unsafe_load` | Arbitrary Python object instantiation | `yaml.safe_load(data)` |
| `eval()` / `exec()` / `compile()` | Arbitrary Python execution | `ast.literal_eval()` for literals, or a strict parser/AST allowlist |
| `xml.etree.ElementTree` / `minidom` / `lxml` (default) | XXE, billion-laughs entity expansion | `defusedxml` (`defusedxml.ElementTree.fromstring`), or `lxml` with `resolve_entities=False, no_network=True, load_dtd=False` |

## Server-Side Template Injection (SSTI) & XSS

- **Never** build template strings from user input (`jinja2.Template(user_input).render()`). Always load static templates from disk via `FileSystemLoader`.
- Enable autoescaping explicitly (`autoescape=select_autoescape(["html", "xml"])`).
- Avoid `|safe` and `Markup(...)` on untrusted data; sanitize rich HTML with `nh3` (Rust-backed) rather than deprecated `bleach`.

## ReDoS Prevention (CWE-1333)

- Avoid nested quantifiers (`(a+)+`, `(\w+\s?)+`) on untrusted input.
- Bound input length *before* matching (`if len(text) > 4096: raise ValueError(...)`).
- For untrusted user-supplied regexes, use linear-time `google-re2` (`re2`) instead of Python's backtracking `re` engine.
