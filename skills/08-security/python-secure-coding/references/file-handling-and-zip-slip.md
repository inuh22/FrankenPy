# File Handling, Path Traversal, and Archive Extraction Security

## Canonical Containment (`Path.is_relative_to`)

Always resolve both the base directory and target path, then verify containment using `Path.is_relative_to()` (Python 3.9+, never `str.startswith()` which is bypassed by sibling prefixes like `/var/data_evil`).

```python
from pathlib import Path, PurePosixPath, PureWindowsPath


def safe_resolve_child(base_dir: Path, untrusted_rel: str) -> Path:
    if "\x00" in untrusted_rel or not untrusted_rel:
        raise ValueError("Invalid or empty path")
    posix = PurePosixPath(untrusted_rel)
    win = PureWindowsPath(untrusted_rel)
    if posix.is_absolute() or win.is_absolute() or win.drive:
        raise ValueError("Absolute or drive-prefixed paths are not permitted")
    if ".." in posix.parts or ".." in win.parts:
        raise PermissionError("Parent traversal segments are not permitted")
    base = base_dir.resolve(strict=True)
    raw_candidate = base / untrusted_rel
    cur = base
    for part in raw_candidate.relative_to(base).parts:
        cur = cur / part
        if cur.is_symlink():
            raise PermissionError("Symlink targets are not permitted")
    candidate = raw_candidate.resolve()
    if not candidate.is_relative_to(base) or candidate == base:
        raise PermissionError("Path escapes allowed base directory")
    return candidate
```

For symlink-hardened POSIX writes where TOCTOU races matter, open with `os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL` or `dir_fd` (`os.open(..., dir_fd=base_fd)`), and set restrictive permissions (`0o600` for secrets/private files).

## Safe Tar and Zip Extraction (PEP 706, Zip Slip, Symlinks, and Archive Bombs)

Both `tarfile` and `zipfile` extraction must enforce identical defense-in-depth invariants:
- Validate positive integer limits (`max_files`, `max_file_bytes`, `max_bytes`).
- Reject non-regular/non-directory entries (symlinks, hardlinks, devices, FIFOs), null bytes, backslashes, colons/NTFS Alternate Data Streams (`file.txt:stream`), Windows drive-relative paths (`C:evil.txt`), absolute paths, any `..` path component (`a/../b.txt`), and any target escaping the extraction root (`Path.is_relative_to()`).
- Apply **PEP 706** `tarfile.data_filter` on Python 3.11.4+ / 3.12+ (with manual validation fallback for Python 3.11.0–3.11.3).
- Stream actual decompressed bytes into an isolated temporary staging directory (never trust spoofable header sizes such as `ZipInfo.file_size` or `TarInfo.size` alone).
- Before committing staged entries into `dest_dir`, verify no destination component is a symlink and refuse to overwrite any pre-existing path, committing with atomic non-overwrite primitives (`os.link` with `O_CREAT | O_EXCL | O_NOFOLLOW` fallback) and rolling back newly committed entries on error. *(Note: staging guarantees failed validation/decompression cannot modify pre-existing files, though multi-file commits are not OS-transactional against a concurrent privileged writer modifying parent directories mid-commit.)*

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

## Upload Validation Checklist & Web Upload Recipes

1. Enforce streaming request size limits before writing to disk.
2. Validate real content magic bytes / parser (e.g., Pillow re-encoding for images), never trust `Content-Type` or filename extensions alone.
3. Generate server-owned UUID storage keys instead of using user-supplied filenames on disk.
4. Store uploads outside web-served/executable directories (`noexec` mount / object storage with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`).
5. **Treat SVG as active XML/HTML (XSS + XXE risk):** Never serve user-uploaded `.svg` files inline from your application origin (an SVG can execute `<script>`). Either disallow SVG uploads, rasterize them in an isolated sandbox, or serve them from a separate sandboxed storage origin with `Content-Disposition: attachment` and `Content-Security-Policy: sandbox`.
6. Use `tempfile.NamedTemporaryFile(delete=True)` or `tempfile.TemporaryDirectory()` — never `tempfile.mktemp()`.

### Streaming Bounded Upload Reader (Sync & Async Safe Pattern)

```python
from typing import BinaryIO

UPLOAD_CHUNK_BYTES = 64 * 1024


def read_bounded_upload(stream: BinaryIO, *, max_bytes: int) -> bytes:
    """Stream an uploaded file in fixed chunks and abort immediately on byte overflow."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    buf = bytearray()
    while True:
        chunk = stream.read(UPLOAD_CHUNK_BYTES)
        if not chunk:
            break
        if len(buf) + len(chunk) > max_bytes:
            buf.clear()
            raise ValueError(f"Upload exceeds {max_bytes} byte limit")
        buf.extend(chunk)
    return bytes(buf)
```

### Safe Image Re-Encoding with Pillow (`MAX_IMAGE_PIXELS` Decompression-Bomb Cap)

```python
import io
from PIL import Image

Image.MAX_IMAGE_PIXELS = 25_000_000  # Block decompression bombs (~25 MP cap)
ALLOWED_IMAGE_FORMATS = frozenset({"JPEG", "PNG", "WEBP"})


def sanitize_uploaded_image(raw_bytes: bytes) -> tuple[bytes, str]:
    """Verify and re-encode an image to strip EXIF/metadata and trailing polyglot payloads."""
    allowed = list(ALLOWED_IMAGE_FORMATS)
    with Image.open(io.BytesIO(raw_bytes), formats=allowed) as img:
        if img.format not in ALLOWED_IMAGE_FORMATS:
            raise ValueError(f"Unsupported image format: {img.format!r}")
        img.verify()

    with Image.open(io.BytesIO(raw_bytes), formats=allowed) as img:
        clean = img.convert("RGB") if img.format == "JPEG" else img.convert("RGBA")
        out = io.BytesIO()
        target_format = "JPEG" if img.format == "JPEG" else "PNG"
        clean.save(out, format=target_format, optimize=True)
        return out.getvalue(), target_format.lower()
```

### Direct-to-Object-Storage Presigned Upload Policy (Large Files)

For uploads larger than a few megabytes, avoid buffering through Python workers:
issue short-lived (e.g., 5-minute) S3/R2/GCS presigned POST policies constrained
by exact server-generated UUID key, `content-length-range`, and exact allowed
`Content-Type`:

```python
import uuid


def create_presigned_upload(s3_client, bucket: str, tenant_id: str, max_bytes: int = 25_000_000) -> dict:
    object_key = f"uploads/{tenant_id}/{uuid.uuid4()}"
    return s3_client.generate_presigned_post(
        Bucket=bucket,
        Key=object_key,
        Fields={"Content-Type": "application/pdf"},
        Conditions=[
            {"Content-Type": "application/pdf"},
            ["content-length-range", 1, max_bytes],
        ],
        ExpiresIn=300,
    )
```
