---
name: python-secure-coding
description: Secure-by-default Python 3.11+ coding against OWASP Top 10:2025 (A01, A05, A08) and OWASP ASVS 5.0.0 (V1, V2, V5). Covers trust boundaries, input validation, safe deserialization (JSON/Pydantic vs pickle/YAML), template and XML/XXE injection, dedicated Secure File Handling & Path Traversal / Zip Slip controls, and dedicated Secure Subprocess Execution & Argument Injection controls. Use when writing or auditing Python code that handles untrusted inputs, files, archives, subprocesses, templates, YAML, or XML.
metadata:
  category: 08-security
  python_baseline: ">=3.11"
  standards:
    - OWASP Top 10:2025 (A01, A05, A08)
    - OWASP ASVS 5.0.0 (V1, V2, V5)
---

# Python Secure Coding

Defensive secure coding standards for Python 3.11+ applications and libraries.
Every external input — HTTP payloads, uploaded files, archive entries, webhook
bodies, queue messages, environment values from untrusted callers, and CLI
arguments — crosses an explicit **trust boundary** and must be validated before
reaching any sensitive sink.

Read [`../../../GUARDRAILS.md`](../../../GUARDRAILS.md) for shared operating rules.

## When NOT to Use

- **SQL queries, dynamic SQL identifiers, ORM security, or PostgreSQL RLS** — see
  [`python-database-security`](../python-database-security/SKILL.md).
- **HTTP/API access control (BOLA/BFLA), SSRF, open redirects, CORS, headers, or rate limiting** — see
  [`python-api-security`](../python-api-security/SKILL.md).
- **Authentication, passwords, JWT, OAuth2/OIDC, sessions, or RBAC/ABAC** — see
  [`python-auth-and-access-control`](../python-auth-and-access-control/SKILL.md).
- **Secret storage, `pydantic-settings`, or CI secret federation** — see
  [`python-secrets-and-config-security`](../python-secrets-and-config-security/SKILL.md).
- **Applied web encryption, signed tokens, or webhook HMAC** — see
  [`python-web-cryptography`](../python-web-cryptography/SKILL.md).
- **Cryptography selection or FIPS 140-3 auditing** — see
  [`python-fips-140-3-audit`](../../../extensions/python-fips-140-3-audit/SKILL.md).

## 1. Input Validation & Trust Boundaries

1. **Classify data by origin**: trusted static config, semi-trusted internal
   service data, and untrusted external input. Never grant an "internal-only"
   exemption to injection or path-safety hygiene.
2. **Validate at the boundary with strict schemas** (`pydantic` v2 with
   `extra="forbid"`). Static type hints alone do **not** enforce runtime safety.
3. **Never use `assert` for runtime security checks** — Python strips `assert`
   statements under `python -O`. Raise explicit `ValueError` / `PermissionError`.

```python
from pydantic import BaseModel, ConfigDict, Field


class DocumentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    title: str = Field(min_length=1, max_length=200)
    category: str = Field(pattern=r"^[a-z0-9_-]{1,32}$")
```

## 2. Safe Deserialization & Dynamic Execution (OWASP A08:2025 / A05:2025)

- **Never call `eval()`, `exec()`, or `compile()` on untrusted input.** Use
  explicit allowlists, structured parsers, or `ast.literal_eval()` for trusted
  literal-only expressions.
- **Never deserialize untrusted bytes with `pickle`, `shelve`, `marshal`, or
  `dill`** — all allow arbitrary code execution (CWE-502). Use JSON + Pydantic.
- **Always use `yaml.safe_load()`** (never `yaml.load()` without `SafeLoader`).
- **Always parse untrusted XML with `defusedxml`** (stdlib `xml.etree` and
  default `lxml` are vulnerable to XXE and billion-laughs DoS, CWE-611).
- **Never render untrusted text as a Jinja2 template** (`render_template_string`
  on user data causes SSTI → RCE, CWE-1336). Render fixed file templates with
  autoescaping enabled and pass user data only as context variables.

```python
import yaml
from defusedxml import ElementTree as DefusedET
from pydantic import BaseModel, ConfigDict


class Payload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: str


# GOOD: safe JSON + schema validation, safe YAML, defused XML
def parse_json_payload(raw: bytes) -> Payload:
    return Payload.model_validate_json(raw)


def parse_yaml_config(raw: str) -> object:
    return yaml.safe_load(raw)


def parse_xml_document(raw: bytes) -> object:
    return DefusedET.fromstring(raw)
```

## 3. Secure File Handling, Path Traversal & Zip Slip (OWASP A01:2025 / ASVS V5)

String prefix checks like `str(target).startswith(str(base))` are **broken** —
they are bypassed by sibling directories sharing a prefix (e.g.,
`/uploads_secret/key.pem` starts with `/uploads`).

### Mandatory File-Path Containment Rules

1. Reject null bytes (`"\x00" in raw_name`) and absolute POSIX/Windows paths
   (`PurePosixPath(raw_name).is_absolute()` / `PureWindowsPath(raw_name).is_absolute()`).
2. Resolve the trusted root directory (`base_dir.resolve(strict=True)`) and the
   joined target path with `Path.resolve()`.
3. Enforce containment with **`target.is_relative_to(base)`** (Python 3.9+),
   never `str(target).startswith(str(base))`.
4. Check for symlinks **before** `.resolve()` (since `.resolve()` dereferences
   symlinks so `resolved.is_symlink()` is always `False`) and use `os.O_NOFOLLOW`
   for TOCTOU-hardened POSIX opens; enforce file size limits and store uploads
   under server-generated opaque IDs (e.g., UUIDs) outside the web root.
5. Use `tempfile.NamedTemporaryFile` / `tempfile.TemporaryDirectory` — never
   predictable `/tmp/...` paths (CWE-377).

```python
from pathlib import Path, PurePosixPath, PureWindowsPath


def resolve_safe_path(base_dir: Path, untrusted_relpath: str) -> Path:
    """Resolve an untrusted relative path strictly inside base_dir (rejecting '..', symlinks & drive prefixes)."""
    if "\x00" in untrusted_relpath or not untrusted_relpath:
        raise ValueError("Invalid path")
    posix = PurePosixPath(untrusted_relpath)
    win = PureWindowsPath(untrusted_relpath)
    if posix.is_absolute() or win.is_absolute() or win.drive:
        raise ValueError("Absolute or drive-prefixed paths are not permitted")
    if ".." in posix.parts or ".." in win.parts:
        raise PermissionError("Parent traversal segments are not permitted")

    base = base_dir.resolve(strict=True)
    raw_candidate = base / untrusted_relpath
    # Reject symlinks anywhere along the untrusted relative path (intermediate dirs or leaf).
    cur = base
    for part in raw_candidate.relative_to(base).parts:
        cur = cur / part
        if cur.is_symlink():
            raise PermissionError("Symlink targets are not permitted")
    candidate = raw_candidate.resolve()

    # GOOD: Path.is_relative_to prevents sibling-prefix bypasses (/uploads_secret)
    if not candidate.is_relative_to(base) or candidate == base:
        raise PermissionError("Path escapes base directory")

    return candidate
```

### Safe Archive Extraction (Zip Slip & Archive-Bomb Prevention)

- **Tar archives (`tarfile`):** Apply **PEP 706** `tarfile.data_filter` on
  Python 3.11.4+ / 3.12+ (with explicit manual validation for Python 3.11.0–3.11.3),
  allow only regular files and directories (reject symlinks, hardlinks, devices,
  and FIFOs), reject null bytes, backslashes, colons/NTFS streams, Windows
  drive-relative paths (`C:evil.txt`), absolute paths, and any `..` segment,
  stream actual extracted bytes into an isolated staging directory against
  positive file-count, per-file, and total uncompressed limits, verify no
  symlink traversal or pre-existing file overwrites, and commit cleanly.
- **Zip archives (`zipfile`):** `zipfile.extractall()` has no built-in `filter`;
  enforce the exact same path, member-type, streaming byte-limit (never trust
  spoofable `info.file_size` headers alone), staging, non-overwrite, and
  symlink-safe commit invariants.
- **Rollback boundary:** Extracting into a temporary staging directory guarantees
  that failed archive validation or size-bomb aborts never touch pre-existing
  files in `dest_dir`; pre-commit symlink/existence checks plus atomic
  non-overwrite file creation (`os.link` / `O_CREAT | O_EXCL | O_NOFOLLOW`)
  prevent accidental overwrites and mitigate symlink races, though multi-file
  commits are not OS-transactional against a concurrent privileged writer
  mutating parent directories mid-commit.

> **Canonical Implementation (`safe_extract_tar` / `safe_extract_zip` & Web Uploads):**
> Use the tested, single-source implementations in
> [`references/file-handling-and-zip-slip.md`](references/file-handling-and-zip-slip.md)
> (covering `safe_extract_tar`, `safe_extract_zip`, `read_bounded_upload`,
> Pillow `MAX_IMAGE_PIXELS` re-encoding, SVG XSS isolation, and S3 presigned
> upload policies). Never call raw `tarfile.extractall()` or `zipfile.extractall()`
> on untrusted archives.

## 4. Secure Subprocess Execution & Argument Injection (OWASP A05:2025 / ASVS V1)

1. **Prefer pure-Python libraries over shelling out** (e.g., `Pillow` over
   ImageMagick `convert`, `pathlib`/`shutil` over `cp`/`rm`).
2. **Never use `os.system()`, `os.popen()`, or `shell=True`** with any dynamic
   or user-influenced value (CWE-78).
3. **Prevent Argument Injection (CWE-88):** Even with `shell=False` and an argv
   list, an input starting with `-` (e.g., `-resize`, `--output=...`) is parsed
   as a CLI option flag by the target executable! A permissive regex like
   `r"[\w.-]+"` still allows both `..` and leading hyphens.
4. **Defense-in-depth checklist for every `subprocess.run()` call:**
   - Pass explicit `shell=False`, `check=True`, and a finite `timeout=...`.
   - Use an absolute executable path (`shutil.which(...)` validated against a
     trusted binary name).
   - Validate untrusted filenames against a strict allowlist rejecting leading
     `-`/`.` and `..`, plus `resolve_safe_path(...)`.
   - Insert `"--"` (end-of-options separator) before positional file arguments
     whenever the executable supports it.
   - Pass minimal environment (`env=...`) so unrelated secrets are not inherited
     by child processes.

```python
import re
import shutil
import subprocess
from pathlib import Path

_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


def run_safe_tool(work_dir: Path, untrusted_name: str) -> str:
    """Execute a fixed binary safely without shell or argument injection."""
    if not _SAFE_FILENAME_RE.fullmatch(untrusted_name) or ".." in untrusted_name:
        raise ValueError("Invalid filename")

    safe_input = resolve_safe_path(work_dir, untrusted_name)
    executable = shutil.which("exiftool")
    if executable is None:
        raise FileNotFoundError("Required executable not found")

    result = subprocess.run(
        [executable, "-json", "--", str(safe_input)],
        shell=False,
        check=True,
        capture_output=True,
        text=True,
        timeout=15,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
    )
    return result.stdout
```

## Anti-Patterns (Never Ship)

- **BAD — Sibling-prefix path bypass:** `if not str(target).startswith(str(base)):` (bypassed by `/uploads_secret/...`).
- **BAD — Argument-injection regex:** `re.fullmatch(r"[\w.-]+", filename)` (accepts `..` and `-flag`).
- **BAD — Shell interpolation:** `subprocess.run(f"cmd {arg}", shell=True)` or `os.system(...)`.
- **BAD — Unsafe deserialization:** `pickle.loads(untrusted)`, `yaml.load(untrusted)`, `xml.etree.ElementTree.fromstring(untrusted)`.
- **BAD — Security via `assert`:** `assert user.is_admin` (vanishes under `python -O`).

## References

- [references/file-handling-and-zip-slip.md](references/file-handling-and-zip-slip.md)
- [references/subprocess-and-injection.md](references/subprocess-and-injection.md)

---

*License & Provenance: Distributed under the MIT License
([`LICENSES/MIT.txt`](../../../LICENSES/MIT.txt)). Consolidated and
security-remediated from `agent-skills-standard` (`python-security` &
`common-security-standards`, MIT, Copyright (c) 2026 Hoang Nguyen); historical
remediation provenance noted for `minhhh/agent-skills` (`python-security-audit`
& `security-audit-principles`, Apache-2.0, Copyright 2026 Mark Proctor,
`mdproctor/cc-praxis`; independently authored with zero retained Apache-2.0
expression). FrankenPy changes: remediated SEC-01 (path-traversal prefix
bypass), SEC-04 (subprocess argument-injection regex), added PEP 706 `tarfile`
filter & Zip Slip streaming/cleanup controls, and updated taxonomy to OWASP
Top 10:2025 and ASVS 5.0.0. See [`../../../SOURCES.md`](../../../SOURCES.md)
and [`../../../NOTICE`](../../../NOTICE).*
