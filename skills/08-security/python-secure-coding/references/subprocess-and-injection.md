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

## Server-Side Template Injection (SSTI) & HTML/URL XSS Defense

- **Never** build template strings from user input (`jinja2.Template(user_input).render()`). Always load static templates from disk via `FileSystemLoader`.
- Enable autoescaping explicitly (`autoescape=select_autoescape(["html", "xml"])`).
- Avoid `|safe` and `Markup(...)` on untrusted data; sanitize rich HTML with `nh3` (Rust-backed) rather than deprecated `bleach`.
- In Django templates, construct dynamic HTML fragments via `django.utils.html.format_html()` (never `mark_safe(f"...")`) and pass structured data to JavaScript exclusively via `{{ payload|json_script:"app-data" }}`.
- **Always validate user-supplied `href`/`src` URLs against a strict scheme allowlist** — HTML autoescaping alone does **not** neutralize `javascript:alert(1)` inside `<a href="{{ url }}">`!

```python
from urllib.parse import urlsplit

ALLOWED_HREF_SCHEMES = frozenset({"https", "http"})


def is_safe_href_url(raw_url: str) -> bool:
    """Allow only https/http URLs or clean single-slash relative paths (block javascript:/data:/vbscript:)."""
    if not raw_url or any(ord(c) < 32 or ord(c) == 127 for c in raw_url):
        return False
    cleaned = raw_url.strip()
    if not cleaned or "\\" in cleaned:
        return False
    if cleaned.startswith("/") and not cleaned.startswith("//"):
        parsed_rel = urlsplit(cleaned)
        return parsed_rel.scheme == "" and parsed_rel.netloc == ""
    parsed = urlsplit(cleaned)
    return parsed.scheme.lower() in ALLOWED_HREF_SCHEMES and bool(parsed.netloc)
```

```python
import nh3
from jinja2 import Environment, FileSystemLoader, select_autoescape


def create_safe_jinja_env(template_dir: str) -> Environment:
    return Environment(
        loader=FileSystemLoader(template_dir),
        autoescape=select_autoescape(["html", "htm", "xml"]),
    )


def sanitize_rich_html(untrusted_html: str) -> str:
    """Sanitize user-authored rich text with Rust-backed nh3 (allowlist tags & attributes)."""
    return nh3.clean(
        untrusted_html,
        tags={"p", "br", "strong", "em", "ul", "ol", "li", "a", "code", "pre"},
        attributes={"a": {"href", "title"}},
        url_schemes={"https", "http", "mailto"},
        link_rel="noopener noreferrer",
    )
```

```python
# Django safe HTML fragment & JS data embedding:
from django.utils.html import format_html


def render_profile_link(display_name: str, profile_url: str) -> str:
    if not is_safe_href_url(profile_url):
        raise ValueError("Unsafe profile URL scheme")
    return format_html('<a href="{}">{}</a>', profile_url, display_name)
```

## ReDoS Prevention (CWE-1333)

- Avoid nested quantifiers (`(a+)+`, `(\w+\s?)+`) on untrusted input.
- Bound input length *before* matching (`if len(text) > 4096: raise ValueError(...)`).
- For untrusted user-supplied regexes, use linear-time `google-re2` (`re2`) instead of Python's backtracking `re` engine.
