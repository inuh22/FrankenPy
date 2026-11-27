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
- **Cryptography selection or FIPS 140-3 auditing** — see
  [`python-crypto-and-fips-audit`](../python-crypto-and-fips-audit/SKILL.md).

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
import json
import yaml
from defusedxml import ElementTree as DefusedET
from pydantic import BaseModel, ConfigDict


class Payload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: str


# GOOD: safe JSON + schema validation, safe YAML, defused XML
def parse_json_payload(raw: bytes) -> Payload:
    return Payload.model_validate(json.loads(raw))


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

1. Reject null bytes (`"\x00" in raw_name`).
2. Resolve both the trusted root directory and the joined target path with
   `Path.resolve()`.
3. Enforce containment with **`target.is_relative_to(base)`** (Python 3.9+),
   never `str(target).startswith(str(base))`.
4. Check `target.is_symlink()` or reject unexpected symlinks when reading/writing
   user-controlled directories; enforce file size limits and store uploads under
   server-generated opaque IDs (e.g., UUIDs) outside the web root.
5. Use `tempfile.NamedTemporaryFile` / `tempfile.TemporaryDirectory` — never
   predictable `/tmp/...` paths (CWE-377).

```python
from pathlib import Path


def resolve_safe_path(base_dir: Path, untrusted_relpath: str) -> Path:
    """Resolve an untrusted relative path strictly inside base_dir."""
    if "\x00" in untrusted_relpath or not untrusted_relpath:
        raise ValueError("Invalid path")

    base = base_dir.resolve()
    candidate = (base / untrusted_relpath).resolve()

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

```python
import os
import shutil
import stat
import tarfile
import tempfile
import zipfile
from pathlib import Path, PurePosixPath, PureWindowsPath

MAX_FILES = 1_000
MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MiB per file
MAX_BYTES = 50 * 1024 * 1024       # 50 MiB total
CHUNK_SIZE = 64 * 1024


def _validate_limits(max_files: int, max_file_bytes: int, max_bytes: int) -> None:
    for name, value in (
        ("max_files", max_files),
        ("max_file_bytes", max_file_bytes),
        ("max_bytes", max_bytes),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"{name} must be a positive integer")


def _validate_archive_target(root: Path, raw_name: str, *, is_dir: bool) -> Path:
    if not raw_name or "\x00" in raw_name or "\\" in raw_name or ":" in raw_name:
        raise PermissionError(f"Unsafe archive member path: {raw_name!r}")
    posix_path = PurePosixPath(raw_name)
    win_path = PureWindowsPath(raw_name)
    if posix_path.is_absolute() or win_path.is_absolute() or win_path.drive:
        raise PermissionError(f"Absolute or drive-qualified archive path: {raw_name!r}")
    if ".." in posix_path.parts or ".." in win_path.parts:
        raise PermissionError(f"Parent-traversal segment disallowed: {raw_name!r}")
    target = (root / posix_path).resolve()
    if not target.is_relative_to(root):
        raise PermissionError(f"Archive member escapes destination: {raw_name!r}")
    if not is_dir and target == root:
        raise PermissionError(f"Invalid archive file target: {raw_name!r}")
    return target


def _open_new_file(path: Path):
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(path, flags, 0o600)
    return os.fdopen(fd, "wb")


def _make_dir(path: Path, created_dirs: list[Path]) -> None:
    missing: list[Path] = []
    cur = path
    while not cur.exists() and not cur.is_symlink():
        missing.append(cur)
        cur = cur.parent
    if cur.is_symlink():
        raise PermissionError(f"Refusing to traverse symlink directory: {cur}")
    if not cur.is_dir():
        raise FileExistsError(f"Parent path is not a directory: {cur}")
    for directory in reversed(missing):
        directory.mkdir()
        created_dirs.append(directory)


def _cleanup_extracted(created_files: list[Path], created_dirs: list[Path]) -> None:
    for path in reversed(created_files):
        path.unlink(missing_ok=True)
    for path in reversed(created_dirs):
        try:
            path.rmdir()
        except OSError:
            pass


def _assert_no_symlink_components(dest_root: Path, rel_path: Path) -> None:
    cur = dest_root
    for part in rel_path.parts:
        cur = cur / part
        if cur.is_symlink():
            raise PermissionError(f"Destination path traverses symlink: {rel_path.as_posix()!r}")


def _prepare_dest_root(dest_dir: Path) -> Path:
    if dest_dir.is_symlink():
        raise PermissionError(f"Destination directory must not be a symlink: {dest_dir}")
    dest_root = dest_dir.resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    return dest_root


def _commit_staged_tree(
    stage_root: Path,
    dest_root: Path,
    staged_dirs: list[Path],
    staged_files: list[Path],
) -> None:
    for staged_dir in staged_dirs:
        rel = staged_dir.relative_to(stage_root)
        _assert_no_symlink_components(dest_root, rel)
        dest_path = dest_root / rel
        if dest_path.exists() and not dest_path.is_dir():
            raise FileExistsError(f"Destination path exists as non-directory: {rel.as_posix()!r}")

    for staged_file in staged_files:
        rel = staged_file.relative_to(stage_root)
        _assert_no_symlink_components(dest_root, rel)
        dest_file = dest_root / rel
        if dest_file.exists() or dest_file.is_symlink():
            raise FileExistsError(f"Refusing to overwrite existing path: {rel.as_posix()!r}")

    committed_files: list[Path] = []
    committed_dirs: list[Path] = []
    try:
        for staged_dir in staged_dirs:
            _make_dir(dest_root / staged_dir.relative_to(stage_root), committed_dirs)
        for staged_file in staged_files:
            rel = staged_file.relative_to(stage_root)
            dest_file = dest_root / rel
            _make_dir(dest_file.parent, committed_dirs)
            _assert_no_symlink_components(dest_root, rel)
            try:
                os.link(staged_file, dest_file)
            except FileExistsError:
                raise
            except OSError:
                with _open_new_file(dest_file) as dst, staged_file.open("rb") as src:
                    shutil.copyfileobj(src, dst, length=CHUNK_SIZE)
            committed_files.append(dest_file)
    except Exception:
        _cleanup_extracted(committed_files, committed_dirs)
        raise


def safe_extract_tar(
    archive_path: Path,
    dest_dir: Path,
    *,
    max_files: int = MAX_FILES,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_bytes: int = MAX_BYTES,
) -> None:
    _validate_limits(max_files, max_file_bytes, max_bytes)
    dest_root = _prepare_dest_root(dest_dir)
    with tempfile.TemporaryDirectory(dir=dest_root, prefix=".extract-stage-") as stage_str:
        stage_root = Path(stage_str).resolve()
        staged_dirs: list[Path] = []
        staged_files: list[Path] = []
        file_count = 0
        total_written = 0
        with tarfile.open(archive_path, "r:*") as tf:
            for member in tf:
                file_count += 1
                if file_count > max_files:
                    raise ValueError("Tar archive exceeds maximum file count")
                if not (member.isfile() or member.isdir()):
                    raise PermissionError(f"Disallowed tar member type: {member.name!r}")
                _validate_archive_target(stage_root, member.name, is_dir=member.isdir())
                if hasattr(tarfile, "data_filter"):
                    member = tarfile.data_filter(member, stage_root)
                target = _validate_archive_target(stage_root, member.name, is_dir=member.isdir())
                if member.isdir():
                    if target != stage_root:
                        _make_dir(target, staged_dirs)
                    continue
                if member.size < 0 or member.size > max_file_bytes:
                    raise ValueError(f"Tar entry exceeds per-file limit: {member.name!r}")
                if total_written + member.size > max_bytes:
                    raise ValueError("Tar archive exceeds maximum uncompressed size")
                _make_dir(target.parent, staged_dirs)
                src = tf.extractfile(member)
                if src is None:
                    raise PermissionError(f"Unreadable tar member: {member.name!r}")
                file_written = 0
                with src, _open_new_file(target) as dst:
                    while chunk := src.read(CHUNK_SIZE):
                        file_written += len(chunk)
                        total_written += len(chunk)
                        if file_written > max_file_bytes:
                            raise ValueError(f"Tar entry exceeds per-file limit: {member.name!r}")
                        if total_written > max_bytes:
                            raise ValueError("Tar archive exceeds maximum uncompressed size")
                        dst.write(chunk)
                staged_files.append(target)
        _commit_staged_tree(stage_root, dest_root, staged_dirs, staged_files)


def safe_extract_zip(
    archive_path: Path,
    dest_dir: Path,
    *,
    max_files: int = MAX_FILES,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_bytes: int = MAX_BYTES,
) -> None:
    _validate_limits(max_files, max_file_bytes, max_bytes)
    dest_root = _prepare_dest_root(dest_dir)
    with tempfile.TemporaryDirectory(dir=dest_root, prefix=".extract-stage-") as stage_str:
        stage_root = Path(stage_str).resolve()
        staged_dirs: list[Path] = []
        staged_files: list[Path] = []
        total_written = 0
        with zipfile.ZipFile(archive_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > max_files:
                raise ValueError("Zip archive exceeds maximum file count")
            for info in infos:
                mode = info.external_attr >> 16
                file_type = stat.S_IFMT(mode)
                if stat.S_ISLNK(mode) or file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
                    raise PermissionError(f"Disallowed zip member type: {info.filename!r}")
                target = _validate_archive_target(stage_root, info.filename, is_dir=info.is_dir())
                if info.is_dir():
                    if target != stage_root:
                        _make_dir(target, staged_dirs)
                    continue
                if info.file_size > max_file_bytes:
                    raise ValueError(f"Zip entry exceeds per-file limit: {info.filename!r}")
                if total_written + info.file_size > max_bytes:
                    raise ValueError("Zip archive exceeds maximum uncompressed size")
                _make_dir(target.parent, staged_dirs)
                file_written = 0
                with zf.open(info, "r") as src, _open_new_file(target) as dst:
                    while chunk := src.read(CHUNK_SIZE):
                        file_written += len(chunk)
                        total_written += len(chunk)
                        if file_written > max_file_bytes:
                            raise ValueError(f"Zip entry exceeds per-file limit: {info.filename!r}")
                        if total_written > max_bytes:
                            raise ValueError("Zip archive exceeds maximum uncompressed size")
                        dst.write(chunk)
                staged_files.append(target)
        _commit_staged_tree(stage_root, dest_root, staged_dirs, staged_files)
```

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
