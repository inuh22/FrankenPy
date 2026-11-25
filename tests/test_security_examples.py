# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Juni (inuh22)
"""Focused local security tests for FrankenPy F-04 (SSRF streaming) and F-05 (archive extraction).

These tests extract and execute the live Python code blocks directly from the
Markdown skill and reference files so documentation and executable behavior
cannot silently drift out of sync.
"""

from __future__ import annotations

import io
import json
import re
import socket
import stat
import struct
import tarfile
import tempfile
import textwrap
import types
import unittest
import zipfile
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SSRF_REF = (
    REPO_ROOT
    / "skills/08-security/python-api-security/references/ssrf-redirects-and-headers.md"
)
SECURE_CODING_SKILL = (
    REPO_ROOT / "skills/08-security/python-secure-coding/SKILL.md"
)
ARCHIVE_REF = (
    REPO_ROOT
    / "skills/08-security/python-secure-coding/references/file-handling-and-zip-slip.md"
)

PY_BLOCK_RE = re.compile(r"```python\n(.*?)```", re.DOTALL)


def _extract_code_block(md_path: Path, needle: str) -> str:
    text = md_path.read_text(encoding="utf-8")
    for match in PY_BLOCK_RE.finditer(text):
        code = textwrap.dedent(match.group(1))
        if needle in code:
            return code
    raise AssertionError(f"Could not find Python code block containing {needle!r} in {md_path}")


def _load_namespace(code: str, extra_modules: dict[str, types.ModuleType] | None = None) -> dict[str, object]:
    ns: dict[str, object] = {}
    if extra_modules:
        with mock.patch.dict("sys.modules", extra_modules):
            exec(compile(code, "<markdown-example>", "exec"), ns)
    else:
        exec(compile(code, "<markdown-example>", "exec"), ns)
    return ns


class _FakeHTTPStatusError(Exception):
    pass


class _FakeHeaders:
    """Minimal case-insensitive headers container matching httpx.Headers.get()."""

    def __init__(self, initial: dict[str, str] | None = None) -> None:
        self._data = {k.lower(): v for k, v in (initial or {}).items()}

    def get(self, key: str, default: str | None = None) -> str | None:
        return self._data.get(key.lower(), default)


class _FakeResponse:
    def __init__(
        self,
        chunks: list[bytes],
        *,
        headers: dict[str, str] | None = None,
        status_code: int = 200,
    ) -> None:
        self._chunks = list(chunks)
        self.headers = _FakeHeaders(headers)
        self.status_code = status_code
        self.closed = False
        self.chunks_yielded = 0
        self.iter_raw_called = False

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.closed = True

    def raise_for_status(self) -> None:
        # Match httpx.Response.raise_for_status(), which raises on non-2xx (including 3xx).
        if not (200 <= self.status_code < 300):
            raise _FakeHTTPStatusError(f"HTTP {self.status_code}")

    def iter_bytes(self, chunk_size: int | None = None):
        raise AssertionError("safe_fetch_json must stream with iter_raw(), not iter_bytes()")

    def iter_raw(self, chunk_size: int | None = None):
        self.iter_raw_called = True
        for chunk in self._chunks:
            self.chunks_yielded += 1
            yield chunk


class _FakeClient:
    last_instance: _FakeClient | None = None
    next_response: _FakeResponse | None = None

    def __init__(
        self,
        *,
        follow_redirects: bool = True,
        trust_env: bool = True,
        timeout: object = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.follow_redirects = follow_redirects
        self.trust_env = trust_env
        self.timeout = timeout
        self.default_headers = dict(headers or {})
        self.get_called = False
        self.stream_calls: list[tuple[str, str, dict[str, str]]] = []
        self.closed = False
        _FakeClient.last_instance = self

    def __enter__(self) -> _FakeClient:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.closed = True

    def get(self, url: str) -> object:
        self.get_called = True
        raise AssertionError("safe_fetch_json must use client.stream(), not client.get()")

    def stream(self, method: str, url: str, *, headers: dict[str, str] | None = None) -> _FakeResponse:
        merged = {**self.default_headers, **(headers or {})}
        self.stream_calls.append((method, url, merged))
        assert _FakeClient.next_response is not None
        return _FakeClient.next_response


def _build_fake_httpx() -> types.ModuleType:
    mod = types.ModuleType("httpx")
    mod.Client = _FakeClient  # type: ignore[attr-defined]
    mod.Timeout = lambda total, connect=None: (total, connect)  # type: ignore[attr-defined]
    return mod


def _fake_public_getaddrinfo(host: str, port: int, type: int = 0) -> list[tuple[object, ...]]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


def _spoof_zip_declared_size(zip_path: Path, spoofed_size: int) -> None:
    """Rewrite uncompressed size fields in a single-entry ZIP to simulate a spoofed header."""
    data = bytearray(zip_path.read_bytes())
    # Local file header signature PK\x03\x04: uncompressed size is 4 bytes at offset 22.
    lfh = data.find(b"PK\x03\x04")
    assert lfh != -1
    struct.pack_into("<I", data, lfh + 22, spoofed_size)
    # Central directory header signature PK\x01\x02: uncompressed size is 4 bytes at offset 24.
    cdh = data.find(b"PK\x01\x02")
    assert cdh != -1
    struct.pack_into("<I", data, cdh + 24, spoofed_size)
    zip_path.write_bytes(bytes(data))


class TestF04SSRFSafeFetchJson(unittest.TestCase):
    """Verify F-04 streaming size enforcement and SSRF validation."""

    @classmethod
    def setUpClass(cls) -> None:
        code = _extract_code_block(SSRF_REF, "def safe_fetch_json(")
        cls.ns = _load_namespace(code, extra_modules={"httpx": _build_fake_httpx()})
        cls.safe_fetch_json = staticmethod(cls.ns["safe_fetch_json"])  # type: ignore[arg-type]
        cls.validate_outbound_url = staticmethod(cls.ns["validate_outbound_url"])  # type: ignore[arg-type]

    def test_valid_json_with_content_length(self) -> None:
        payload = json.dumps({"ok": True, "items": [1, 2, 3]}).encode("utf-8")
        resp = _FakeResponse(
            [payload[:8], payload[8:]],
            headers={"Content-Length": str(len(payload)), "Content-Encoding": "identity"},
        )
        _FakeClient.next_response = resp
        with mock.patch.dict("os.environ", {"HTTPS_PROXY": "http://127.0.0.1:8888", "ALL_PROXY": "http://127.0.0.1:8888"}):
            with mock.patch("socket.getaddrinfo", side_effect=_fake_public_getaddrinfo):
                result = self.safe_fetch_json("https://api.example.com/v1/data", frozenset({"api.example.com"}))
        self.assertEqual(result, {"ok": True, "items": [1, 2, 3]})
        self.assertIsNotNone(_FakeClient.last_instance)
        assert _FakeClient.last_instance is not None
        self.assertFalse(_FakeClient.last_instance.follow_redirects)
        self.assertFalse(_FakeClient.last_instance.trust_env)
        self.assertFalse(_FakeClient.last_instance.get_called)
        self.assertEqual(
            _FakeClient.last_instance.stream_calls,
            [("GET", "https://api.example.com/v1/data", {"Accept-Encoding": "identity"})],
        )
        self.assertTrue(resp.iter_raw_called)
        self.assertTrue(resp.closed)
        self.assertTrue(_FakeClient.last_instance.closed)

    def test_valid_chunked_json_without_content_length(self) -> None:
        payload = json.dumps({"status": "healthy"}).encode("utf-8")
        resp = _FakeResponse([payload[:5], payload[5:]], headers={})
        _FakeClient.next_response = resp
        with mock.patch("socket.getaddrinfo", side_effect=_fake_public_getaddrinfo):
            result = self.safe_fetch_json(
                "https://api.example.com/health",
                frozenset({"api.example.com"}),
                max_bytes=128,
            )
        self.assertEqual(result, {"status": "healthy"})
        self.assertTrue(resp.closed)

    def test_rejects_oversized_content_length_before_reading_stream(self) -> None:
        resp = _FakeResponse([b'{"a": 1}'], headers={"Content-Length": "99999999"})
        _FakeClient.next_response = resp
        with mock.patch("socket.getaddrinfo", side_effect=_fake_public_getaddrinfo):
            with self.assertRaisesRegex(ValueError, "exceeds"):
                self.safe_fetch_json(
                    "https://api.example.com/big",
                    frozenset({"api.example.com"}),
                    max_bytes=1024,
                )
        self.assertEqual(resp.chunks_yielded, 0)
        self.assertTrue(resp.closed)

    def test_rejects_malformed_or_negative_content_length(self) -> None:
        for bad_header in ("not-a-number", "-5"):
            resp = _FakeResponse([b"{}"], headers={"Content-Length": bad_header})
            _FakeClient.next_response = resp
            with mock.patch("socket.getaddrinfo", side_effect=_fake_public_getaddrinfo):
                with self.assertRaises(ValueError):
                    self.safe_fetch_json(
                        "https://api.example.com/bad-cl",
                        frozenset({"api.example.com"}),
                        max_bytes=1024,
                    )
            self.assertEqual(resp.chunks_yielded, 0)
            self.assertTrue(resp.closed)

    def test_aborts_chunked_stream_exceeding_limit_early(self) -> None:
        # 5 chunks of 400 bytes each; limit is 1000 bytes -> must stop on chunk 3.
        resp = _FakeResponse([b"x" * 400] * 5, headers={})
        _FakeClient.next_response = resp
        with mock.patch("socket.getaddrinfo", side_effect=_fake_public_getaddrinfo):
            with self.assertRaisesRegex(ValueError, "exceeds"):
                self.safe_fetch_json(
                    "https://api.example.com/stream",
                    frozenset({"api.example.com"}),
                    max_bytes=1000,
                )
        self.assertEqual(resp.chunks_yielded, 3)
        self.assertTrue(resp.closed)

    def test_aborts_spoofed_small_content_length(self) -> None:
        # Server claims 10 bytes, actually streams 2000 bytes.
        resp = _FakeResponse([b"a" * 600, b"b" * 600, b"c" * 800], headers={"Content-Length": "10"})
        _FakeClient.next_response = resp
        with mock.patch("socket.getaddrinfo", side_effect=_fake_public_getaddrinfo):
            with self.assertRaisesRegex(ValueError, "exceeds"):
                self.safe_fetch_json(
                    "https://api.example.com/spoof",
                    frozenset({"api.example.com"}),
                    max_bytes=1000,
                )
        self.assertEqual(resp.chunks_yielded, 2)
        self.assertTrue(resp.closed)

    def test_propagates_http_status_error_and_closes_stream(self) -> None:
        for status_code in (302, 307, 404, 502):
            with self.subTest(status_code=status_code):
                resp = _FakeResponse(
                    [b'{"error": "nope"}'],
                    headers={"Location": "http://169.254.169.254/latest/meta-data/"} if status_code < 400 else {},
                    status_code=status_code,
                )
                _FakeClient.next_response = resp
                with mock.patch("socket.getaddrinfo", side_effect=_fake_public_getaddrinfo):
                    with self.assertRaises(_FakeHTTPStatusError):
                        self.safe_fetch_json("https://api.example.com/err", frozenset({"api.example.com"}))
                self.assertEqual(resp.chunks_yielded, 0)
                self.assertTrue(resp.closed)

    def test_rejects_non_identity_content_encoding_before_reading(self) -> None:
        for encoding in ("gzip", "br", "deflate", "gzip, br"):
            with self.subTest(content_encoding=encoding):
                resp = _FakeResponse([b"\x1f\x8b\x08\x00"], headers={"Content-Encoding": encoding})
                _FakeClient.next_response = resp
                with mock.patch("socket.getaddrinfo", side_effect=_fake_public_getaddrinfo):
                    with self.assertRaisesRegex(ValueError, "Content-Encoding"):
                        self.safe_fetch_json("https://api.example.com/compressed", frozenset({"api.example.com"}))
                self.assertEqual(resp.chunks_yielded, 0)
                self.assertTrue(resp.closed)

    def test_rejects_ssrf_targets(self) -> None:
        allowed = frozenset({"api.example.com"})
        for bad_url in (
            "http://api.example.com/v1",
            "https://user:pass@api.example.com/v1",
            "https://api.example.com:0/v1",
            "https://api.example.com:8443/v1",
            "https://evil.example.com/v1",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad_url}"):
                self.validate_outbound_url(bad_url, allowed_hosts=allowed)

        for private_ip in ("127.0.0.1", "169.254.169.254", "10.0.0.1", "::ffff:127.0.0.1", "::1"):
            def _bad_dns(host: str, port: int, type: int = 0, ip: str = private_ip):
                fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
                return [(fam, socket.SOCK_STREAM, 6, "", (ip, port))]

            with mock.patch("socket.getaddrinfo", side_effect=_bad_dns):
                with self.assertRaisesRegex(ValueError, "non-global", msg=f"Should reject {private_ip}"):
                    self.validate_outbound_url("https://api.example.com/v1", allowed_hosts=allowed)


class TestF05ArchiveExtraction(unittest.TestCase):
    """Verify F-05 TAR and ZIP extraction examples in both SKILL.md and reference."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.skill_code = _extract_code_block(SECURE_CODING_SKILL, "def safe_extract_tar(")
        cls.ref_code = _extract_code_block(ARCHIVE_REF, "def safe_extract_tar(")
        cls.implementations = [
            ("SKILL.md", _load_namespace(cls.skill_code)),
            ("file-handling-and-zip-slip.md", _load_namespace(cls.ref_code)),
        ]

    def test_skill_and_reference_implementations_match(self) -> None:
        self.assertEqual(self.skill_code.strip(), self.ref_code.strip())

    def test_safe_extract_tar_valid_including_dot_dir(self) -> None:
        for label, ns in self.implementations:
            safe_extract_tar = ns["safe_extract_tar"]
            with self.subTest(source=label), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                archive = tmp_path / "good.tar.gz"
                dest = tmp_path / "out"
                with tarfile.open(archive, "w:gz") as tf:
                    dot = tarfile.TarInfo(".")
                    dot.type = tarfile.DIRTYPE
                    tf.addfile(dot)
                    sub = tarfile.TarInfo("nested")
                    sub.type = tarfile.DIRTYPE
                    tf.addfile(sub)
                    data = b"hello tar"
                    finfo = tarfile.TarInfo("nested/hello.txt")
                    finfo.size = len(data)
                    tf.addfile(finfo, io.BytesIO(data))
                safe_extract_tar(archive, dest)
                self.assertEqual((dest / "nested/hello.txt").read_bytes(), b"hello tar")

    def test_safe_extract_tar_blocks_traversal_and_absolute_paths(self) -> None:
        for label, ns in self.implementations:
            safe_extract_tar = ns["safe_extract_tar"]
            for bad_name in ("../escape.txt", "nested/../../escape.txt", "/etc/passwd", r"..\escape.txt"):
                with self.subTest(source=label, member=bad_name), tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    archive = tmp_path / "bad.tar"
                    dest = tmp_path / "out"
                    with tarfile.open(archive, "w") as tf:
                        good = tarfile.TarInfo("sub/ok.txt")
                        good.size = 2
                        tf.addfile(good, io.BytesIO(b"ok"))
                        evil = tarfile.TarInfo(bad_name)
                        evil.size = 4
                        tf.addfile(evil, io.BytesIO(b"evil"))
                    with self.assertRaises((PermissionError, tarfile.FilterError)):
                        safe_extract_tar(archive, dest)
                    self.assertFalse((tmp_path / "escape.txt").exists())
                    self.assertEqual(list(dest.iterdir()), [])

    def test_safe_extract_tar_blocks_symlinks_hardlinks_and_fifos(self) -> None:
        for label, ns in self.implementations:
            safe_extract_tar = ns["safe_extract_tar"]
            for kind, tar_type in (("symlink", tarfile.SYMTYPE), ("hardlink", tarfile.LNKTYPE), ("fifo", tarfile.FIFOTYPE)):
                with self.subTest(source=label, kind=kind), tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    archive = tmp_path / f"{kind}.tar"
                    dest = tmp_path / "out"
                    with tarfile.open(archive, "w") as tf:
                        info = tarfile.TarInfo("bad_entry")
                        info.type = tar_type
                        if tar_type in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                            info.linkname = "/etc/passwd"
                        tf.addfile(info)
                    with self.assertRaises((PermissionError, tarfile.FilterError)):
                        safe_extract_tar(archive, dest)
                    self.assertEqual(list(dest.iterdir()), [])

    def test_safe_extract_tar_enforces_count_per_file_and_total_limits_with_cleanup(self) -> None:
        for label, ns in self.implementations:
            safe_extract_tar = ns["safe_extract_tar"]
            with self.subTest(source=label, case="file_count"), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                archive = tmp_path / "many.tar"
                dest = tmp_path / "out"
                dest.mkdir()
                keep = dest / "keep.txt"
                keep.write_bytes(b"preexisting")
                with tarfile.open(archive, "w") as tf:
                    for i in range(4):
                        info = tarfile.TarInfo(f"sub/f{i}.txt")
                        info.size = 3
                        tf.addfile(info, io.BytesIO(b"abc"))
                with self.assertRaisesRegex(ValueError, "file count"):
                    safe_extract_tar(archive, dest, max_files=2)
                self.assertEqual(list(dest.iterdir()), [keep])

            with self.subTest(source=label, case="per_file_bytes"), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                archive = tmp_path / "bigfile.tar"
                dest = tmp_path / "out"
                with tarfile.open(archive, "w") as tf:
                    info = tarfile.TarInfo("big.bin")
                    info.size = 200
                    tf.addfile(info, io.BytesIO(b"a" * 200))
                with self.assertRaisesRegex(ValueError, "per-file"):
                    safe_extract_tar(archive, dest, max_file_bytes=100, max_bytes=1000)
                self.assertEqual(list(dest.iterdir()), [])

            with self.subTest(source=label, case="total_bytes"), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                archive = tmp_path / "bomb.tar.gz"
                dest = tmp_path / "out"
                with tarfile.open(archive, "w:gz") as tf:
                    for i in range(3):
                        info = tarfile.TarInfo(f"dir/chunk{i}.bin")
                        info.size = 80
                        tf.addfile(info, io.BytesIO(b"z" * 80))
                with self.assertRaisesRegex(ValueError, "maximum uncompressed size"):
                    safe_extract_tar(archive, dest, max_file_bytes=100, max_bytes=150)
                self.assertEqual(list(dest.iterdir()), [])

    def test_safe_extract_tar_python311_fallback_without_data_filter(self) -> None:
        ns = self.implementations[0][1]
        safe_extract_tar = ns["safe_extract_tar"]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            archive = tmp_path / "escape.tar"
            dest = tmp_path / "out"
            with tarfile.open(archive, "w") as tf:
                evil = tarfile.TarInfo("../escape.txt")
                evil.size = 4
                tf.addfile(evil, io.BytesIO(b"evil"))
            fake_tarfile = types.SimpleNamespace(open=tarfile.open)
            with mock.patch.dict(ns, {"tarfile": fake_tarfile}):
                with self.assertRaises(PermissionError):
                    safe_extract_tar(archive, dest)
            self.assertFalse((tmp_path / "escape.txt").exists())

    def test_safe_extract_zip_valid(self) -> None:
        for label, ns in self.implementations:
            safe_extract_zip = ns["safe_extract_zip"]
            with self.subTest(source=label), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                archive = tmp_path / "good.zip"
                dest = tmp_path / "out"
                with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("nested/", "")
                    zf.writestr("nested/hello.txt", b"hello zip")
                safe_extract_zip(archive, dest)
                self.assertEqual((dest / "nested/hello.txt").read_bytes(), b"hello zip")

    def test_safe_extract_zip_blocks_traversal_backslash_and_symlinks(self) -> None:
        for label, ns in self.implementations:
            safe_extract_zip = ns["safe_extract_zip"]
            for bad_name in ("../escape.txt", "nested/../../escape.txt", "/etc/passwd", r"..\escape.txt"):
                with self.subTest(source=label, member=bad_name), tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    archive = tmp_path / "bad.zip"
                    dest = tmp_path / "out"
                    with zipfile.ZipFile(archive, "w") as zf:
                        zf.writestr("sub/ok.txt", b"ok")
                        zf.writestr(bad_name, b"evil")
                    with self.assertRaises(PermissionError):
                        safe_extract_zip(archive, dest)
                    self.assertFalse((tmp_path / "escape.txt").exists())
                    self.assertEqual(list(dest.iterdir()), [])

            with self.subTest(source=label, member="symlink"), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                archive = tmp_path / "sym.zip"
                dest = tmp_path / "out"
                with zipfile.ZipFile(archive, "w") as zf:
                    info = zipfile.ZipInfo("link.txt")
                    info.external_attr = (stat.S_IFLNK | 0o777) << 16
                    zf.writestr(info, "/etc/passwd")
                with self.assertRaises(PermissionError):
                    safe_extract_zip(archive, dest)
                self.assertEqual(list(dest.iterdir()), [])

    def test_safe_extract_zip_enforces_limits_and_catches_spoofed_header_bomb(self) -> None:
        for label, ns in self.implementations:
            safe_extract_zip = ns["safe_extract_zip"]
            with self.subTest(source=label, case="file_count"), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                archive = tmp_path / "many.zip"
                dest = tmp_path / "out"
                with zipfile.ZipFile(archive, "w") as zf:
                    for i in range(4):
                        zf.writestr(f"f{i}.txt", b"abc")
                with self.assertRaisesRegex(ValueError, "file count"):
                    safe_extract_zip(archive, dest, max_files=2)
                self.assertEqual(list(dest.iterdir()), [])

            with self.subTest(source=label, case="total_bytes_with_cleanup"), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                archive = tmp_path / "total.zip"
                dest = tmp_path / "out"
                dest.mkdir()
                keep = dest / "keep.txt"
                keep.write_bytes(b"preexisting")
                with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("sub/a.bin", b"a" * 80)
                    zf.writestr("sub/b.bin", b"b" * 80)
                with self.assertRaisesRegex(ValueError, "maximum uncompressed size"):
                    safe_extract_zip(archive, dest, max_file_bytes=100, max_bytes=120)
                self.assertEqual(list(dest.iterdir()), [keep])

            with self.subTest(source=label, case="spoofed_file_size_real_zip"), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                archive = tmp_path / "spoofed.zip"
                dest = tmp_path / "out"
                with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("bomb.bin", b"A" * 200_000)
                # Spoof header file_size to 10 bytes so header-only checks would be bypassed.
                _spoof_zip_declared_size(archive, 10)
                with zipfile.ZipFile(archive, "r") as zf:
                    self.assertEqual(zf.infolist()[0].file_size, 10)
                # Older CPython streams past spoofed file_size (caught by ValueError);
                # CPython 3.14+ clips to file_size and fails CRC (BadZipFile). Either way,
                # extraction must fail and clean up partial outputs.
                with self.assertRaises((ValueError, zipfile.BadZipFile)):
                    safe_extract_zip(archive, dest, max_file_bytes=50_000, max_bytes=100_000)
                self.assertEqual(list(dest.iterdir()), [])

            with self.subTest(source=label, case="spoofed_header_streaming_counter"), tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                archive = tmp_path / "stream_bomb.zip"
                dest = tmp_path / "out"
                with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("sub/bomb.bin", b"A" * 10)
                # Simulate an unclipped deflate stream whose declared info.file_size is 10
                # while actual decompressed bytes stream 200_000 bytes.
                def _streaming_bomb_open(zf_self, name, mode="r", *args, **kwargs):
                    return io.BytesIO(b"A" * 200_000)

                with mock.patch.object(zipfile.ZipFile, "open", side_effect=_streaming_bomb_open, autospec=True):
                    with self.assertRaisesRegex(ValueError, "per-file"):
                        safe_extract_zip(archive, dest, max_file_bytes=50_000, max_bytes=100_000)
                self.assertEqual(list(dest.iterdir()), [])

    def test_rejects_drive_relative_ads_and_in_bounds_dotdot_paths(self) -> None:
        bad_names = ("C:evil.txt", "file.txt:stream", "a/../b.txt", "nested/file.txt:Zone.Identifier")
        for label, ns in self.implementations:
            safe_extract_tar = ns["safe_extract_tar"]
            safe_extract_zip = ns["safe_extract_zip"]
            for bad_name in bad_names:
                with self.subTest(source=label, fmt="tar", member=bad_name), tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    archive = tmp_path / "bad.tar"
                    dest = tmp_path / "out"
                    with tarfile.open(archive, "w") as tf:
                        info = tarfile.TarInfo(bad_name)
                        info.size = 4
                        tf.addfile(info, io.BytesIO(b"evil"))
                    with self.assertRaises(PermissionError):
                        safe_extract_tar(archive, dest)
                    self.assertEqual(list(dest.iterdir()), [])

                with self.subTest(source=label, fmt="zip", member=bad_name), tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    archive = tmp_path / "bad.zip"
                    dest = tmp_path / "out"
                    with zipfile.ZipFile(archive, "w") as zf:
                        zf.writestr(bad_name, b"evil")
                    with self.assertRaises(PermissionError):
                        safe_extract_zip(archive, dest)
                    self.assertEqual(list(dest.iterdir()), [])

    def test_rejects_zero_negative_and_bool_limits(self) -> None:
        bad_kwargs_list = (
            {"max_files": 0},
            {"max_files": -1},
            {"max_files": False},
            {"max_file_bytes": 0},
            {"max_file_bytes": -10},
            {"max_bytes": 0},
            {"max_bytes": -5},
            {"max_bytes": True},
        )
        for label, ns in self.implementations:
            safe_extract_tar = ns["safe_extract_tar"]
            safe_extract_zip = ns["safe_extract_zip"]
            with tempfile.TemporaryDirectory() as tmp:
                tmp_path = Path(tmp)
                tar_arch = tmp_path / "ok.tar"
                zip_arch = tmp_path / "ok.zip"
                dest = tmp_path / "out"
                with tarfile.open(tar_arch, "w") as tf:
                    info = tarfile.TarInfo("a.txt")
                    info.size = 2
                    tf.addfile(info, io.BytesIO(b"ok"))
                with zipfile.ZipFile(zip_arch, "w") as zf:
                    zf.writestr("a.txt", b"ok")
                for kwargs in bad_kwargs_list:
                    with self.subTest(source=label, fmt="tar", kwargs=kwargs):
                        with self.assertRaisesRegex(ValueError, "positive integer"):
                            safe_extract_tar(tar_arch, dest, **kwargs)
                    with self.subTest(source=label, fmt="zip", kwargs=kwargs):
                        with self.assertRaisesRegex(ValueError, "positive integer"):
                            safe_extract_zip(zip_arch, dest, **kwargs)

    def test_prevents_preexisting_file_overwrite_and_preserves_on_malicious_archive(self) -> None:
        for label, ns in self.implementations:
            safe_extract_tar = ns["safe_extract_tar"]
            safe_extract_zip = ns["safe_extract_zip"]

            # Pre-existing file followed by malicious archive entry (TAR & ZIP)
            for fmt in ("tar", "zip"):
                with self.subTest(source=label, fmt=fmt, case="preexisting_then_malicious"), tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    dest = tmp_path / "out"
                    dest.mkdir()
                    existing = dest / "important.txt"
                    existing.write_bytes(b"ORIGINAL_DATA")
                    archive = tmp_path / f"attack.{fmt}"
                    if fmt == "tar":
                        with tarfile.open(archive, "w") as tf:
                            f1 = tarfile.TarInfo("important.txt")
                            f1.size = 9
                            tf.addfile(f1, io.BytesIO(b"CORRUPTED"))
                            f2 = tarfile.TarInfo("../escape.txt")
                            f2.size = 4
                            tf.addfile(f2, io.BytesIO(b"evil"))
                        with self.assertRaises((PermissionError, tarfile.FilterError)):
                            safe_extract_tar(archive, dest)
                    else:
                        with zipfile.ZipFile(archive, "w") as zf:
                            zf.writestr("important.txt", b"CORRUPTED")
                            zf.writestr("../escape.txt", b"evil")
                        with self.assertRaises(PermissionError):
                            safe_extract_zip(archive, dest)
                    self.assertEqual(existing.read_bytes(), b"ORIGINAL_DATA")
                    self.assertEqual(list(dest.iterdir()), [existing])

                # Pre-existing file with otherwise valid archive must still refuse overwrite
                with self.subTest(source=label, fmt=fmt, case="direct_overwrite_refused"), tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    dest = tmp_path / "out"
                    dest.mkdir()
                    existing = dest / "important.txt"
                    existing.write_bytes(b"ORIGINAL_DATA")
                    archive = tmp_path / f"overwrite.{fmt}"
                    if fmt == "tar":
                        with tarfile.open(archive, "w") as tf:
                            f1 = tarfile.TarInfo("new.txt")
                            f1.size = 3
                            tf.addfile(f1, io.BytesIO(b"new"))
                            f2 = tarfile.TarInfo("important.txt")
                            f2.size = 9
                            tf.addfile(f2, io.BytesIO(b"CORRUPTED"))
                        with self.assertRaises(FileExistsError):
                            safe_extract_tar(archive, dest)
                    else:
                        with zipfile.ZipFile(archive, "w") as zf:
                            zf.writestr("new.txt", b"new")
                            zf.writestr("important.txt", b"CORRUPTED")
                        with self.assertRaises(FileExistsError):
                            safe_extract_zip(archive, dest)
                    self.assertEqual(existing.read_bytes(), b"ORIGINAL_DATA")
                    self.assertEqual(list(dest.iterdir()), [existing])

    def test_rejects_preexisting_symlink_targets_and_symlink_dest(self) -> None:
        for label, ns in self.implementations:
            safe_extract_tar = ns["safe_extract_tar"]
            safe_extract_zip = ns["safe_extract_zip"]

            for fmt in ("tar", "zip"):
                with self.subTest(source=label, fmt=fmt, case="symlink_parent_dir"), tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    outside = tmp_path / "outside"
                    outside.mkdir()
                    dest = tmp_path / "out"
                    dest.mkdir()
                    (dest / "sub").symlink_to(outside)
                    archive = tmp_path / f"symdir.{fmt}"
                    if fmt == "tar":
                        with tarfile.open(archive, "w") as tf:
                            f1 = tarfile.TarInfo("sub/pwn.txt")
                            f1.size = 3
                            tf.addfile(f1, io.BytesIO(b"pwn"))
                        with self.assertRaises(PermissionError):
                            safe_extract_tar(archive, dest)
                    else:
                        with zipfile.ZipFile(archive, "w") as zf:
                            zf.writestr("sub/pwn.txt", b"pwn")
                        with self.assertRaises(PermissionError):
                            safe_extract_zip(archive, dest)
                    self.assertEqual(list(outside.iterdir()), [])

                with self.subTest(source=label, fmt=fmt, case="internal_file_symlink"), tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    dest = tmp_path / "out"
                    dest.mkdir()
                    victim = dest / "victim.txt"
                    victim.write_bytes(b"SAFE")
                    (dest / "alias.txt").symlink_to(victim)
                    archive = tmp_path / f"symfile.{fmt}"
                    if fmt == "tar":
                        with tarfile.open(archive, "w") as tf:
                            f1 = tarfile.TarInfo("alias.txt")
                            f1.size = 3
                            tf.addfile(f1, io.BytesIO(b"pwn"))
                        with self.assertRaises(PermissionError):
                            safe_extract_tar(archive, dest)
                    else:
                        with zipfile.ZipFile(archive, "w") as zf:
                            zf.writestr("alias.txt", b"pwn")
                        with self.assertRaises(PermissionError):
                            safe_extract_zip(archive, dest)
                    self.assertEqual(victim.read_bytes(), b"SAFE")

                with self.subTest(source=label, fmt=fmt, case="dest_dir_is_symlink"), tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    real_dir = tmp_path / "real"
                    real_dir.mkdir()
                    sym_dest = tmp_path / "sym_dest"
                    sym_dest.symlink_to(real_dir)
                    archive = tmp_path / f"ok.{fmt}"
                    if fmt == "tar":
                        with tarfile.open(archive, "w") as tf:
                            f1 = tarfile.TarInfo("ok.txt")
                            f1.size = 2
                            tf.addfile(f1, io.BytesIO(b"ok"))
                        with self.assertRaises(PermissionError):
                            safe_extract_tar(archive, sym_dest)
                    else:
                        with zipfile.ZipFile(archive, "w") as zf:
                            zf.writestr("ok.txt", b"ok")
                        with self.assertRaises(PermissionError):
                            safe_extract_zip(archive, sym_dest)
                    self.assertEqual(list(real_dir.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
