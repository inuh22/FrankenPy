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
SSRF_SKILL = (
    REPO_ROOT / "skills/08-security/python-api-security/SKILL.md"
)
SSRF_REF = (
    REPO_ROOT
    / "skills/08-security/python-api-security/references/ssrf-redirects-and-headers.md"
)
LOGGING_SKILL = (
    REPO_ROOT / "skills/08-security/python-security-logging-and-errors/SKILL.md"
)
LOGGING_REF = (
    REPO_ROOT
    / "skills/08-security/python-security-logging-and-errors/references/audit-events-and-redaction.md"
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
    """Verify F-04 streaming size enforcement and SSRF validation (canonical reference per D-03)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.ref_code = _extract_code_block(SSRF_REF, "def safe_fetch_json(")
        cls.ns = _load_namespace(cls.ref_code, extra_modules={"httpx": _build_fake_httpx()})
        cls.safe_fetch_json = staticmethod(cls.ns["safe_fetch_json"])  # type: ignore[arg-type]
        cls.validate_outbound_url = staticmethod(cls.ns["validate_outbound_url"])  # type: ignore[arg-type]

    def test_ssrf_implementation_is_deduplicated_to_canonical_reference(self) -> None:
        skill_text = SSRF_SKILL.read_text(encoding="utf-8")
        self.assertNotIn("def safe_fetch_json(", skill_text)
        self.assertNotIn("def validate_outbound_url(", skill_text)
        self.assertIn("references/ssrf-redirects-and-headers.md", skill_text)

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

        for private_ip in (
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "::ffff:127.0.0.1",
            "::1",
            "224.0.0.1",
            "239.255.255.250",
            "ff02::1",
            "ff0e::1",
            "64:ff9b::169.254.169.254",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::127.0.0.1",
            "::ffff:0:127.0.0.1",
            "2002:7f00:0001::1",
        ):
            def _bad_dns(host: str, port: int, type: int = 0, ip: str = private_ip):
                fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
                return [(fam, socket.SOCK_STREAM, 6, "", (ip, port))]

            with mock.patch("socket.getaddrinfo", side_effect=_bad_dns):
                with self.assertRaisesRegex(ValueError, "Blocked", msg=f"Should reject {private_ip}"):
                    self.validate_outbound_url("https://api.example.com/v1", allowed_hosts=allowed)


class TestF05ArchiveExtraction(unittest.TestCase):
    """Verify F-05 TAR and ZIP extraction in canonical reference (D-03 deduplicated)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.ref_code = _extract_code_block(ARCHIVE_REF, "def safe_extract_tar(")
        cls.implementations = [
            ("file-handling-and-zip-slip.md", _load_namespace(cls.ref_code)),
        ]

    def test_archive_extraction_is_deduplicated_to_canonical_reference(self) -> None:
        skill_text = SECURE_CODING_SKILL.read_text(encoding="utf-8")
        self.assertNotIn("def safe_extract_tar(", skill_text)
        self.assertNotIn("def safe_extract_zip(", skill_text)
        self.assertIn("references/file-handling-and-zip-slip.md", skill_text)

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


class TestSecurityRedactorsAndPathContainment(unittest.TestCase):
    """Verify hardened log redactors and safe_resolve_child parity."""

    def test_redactors_handle_cycles_key_variants_tuples_and_dsns(self) -> None:
        class _FakeExc(Exception):
            pass

        obs_skill = REPO_ROOT / "skills/05-debugging-and-errors/python-observability/SKILL.md"
        obs_text = obs_skill.read_text(encoding="utf-8")
        self.assertLess(
            obs_text.index("structlog.processors.format_exc_info"),
            obs_text.index("redact_sensitive_fields,"),
            "python-observability/SKILL.md must run redact_sensitive_fields AFTER format_exc_info",
        )
        # D-03 deduplication guards: canonical redactor lives only in python-security-logging-and-errors/SKILL.md.
        self.assertNotIn("def redact_sensitive(", obs_text)
        self.assertIn("python-security-logging-and-errors/SKILL.md", obs_text)
        logging_ref_text = LOGGING_REF.read_text(encoding="utf-8")
        self.assertNotIn("def redact_security_processor(", logging_ref_text)
        self.assertIn("redact_sensitive_fields", logging_ref_text)
        self.assertIn("../SKILL.md", logging_ref_text)

        skill_ns = _load_namespace(_extract_code_block(LOGGING_SKILL, "def redact_sensitive_fields("))
        processors = [
            ("python-security-logging-and-errors/SKILL.md", skill_ns["redact_sensitive_fields"]),
        ]
        for label, proc in processors:
            with self.subTest(source=label):
                cyc: dict[str, object] = {}
                cyc["self"] = cyc
                payload = {
                    "x-api-key": "sk-live-secret",
                    "db_password": "pw",
                    "db_password_v2": "pw2_infix",
                    "set-cookie": "sid=abc",
                    "set_cookie": "sid=xyz",
                    "dob": "1990-01-01",
                    "credit_card": "4111-1111-1111-1111",
                    "card_number": "4111111111111111",
                    "iban": "DE89370400440532013000",
                    "redis_dsn": "redis://:redissecret@redis:6379/0",
                    "err": _FakeExc("Bearer secret_exc_12345678\r\nFAKE_LOG"),
                    "exception": "Traceback (most recent call last):\nRuntimeError: Bearer secret_tb_12345678\x1b[31m",
                    "headers": ("ok", {"password": "pw", "dsn": "postgresql://admin:s3cr3t@db:5432/app"}),
                    "tags": {"Bearer secret_set_12345678"},
                    "loop": cyc,
                }
                scrubbed = proc(None, "info", payload)
                self.assertEqual(scrubbed["x-api-key"], "[REDACTED]")
                self.assertEqual(scrubbed["db_password"], "[REDACTED]")
                self.assertEqual(scrubbed["db_password_v2"], "[REDACTED]")
                self.assertEqual(scrubbed["set-cookie"], "[REDACTED]")
                self.assertEqual(scrubbed["set_cookie"], "[REDACTED]")
                self.assertEqual(scrubbed["dob"], "[REDACTED]")
                self.assertEqual(scrubbed["credit_card"], "[REDACTED]")
                self.assertEqual(scrubbed["card_number"], "[REDACTED]")
                self.assertEqual(scrubbed["iban"], "[REDACTED]")
                self.assertNotIn("redissecret", scrubbed["redis_dsn"])
                self.assertNotIn("secret_exc_12345678", str(scrubbed["err"]))
                self.assertNotIn("\r", str(scrubbed["err"]))
                self.assertNotIn("\n", str(scrubbed["err"]))
                self.assertNotIn("secret_tb_12345678", scrubbed["exception"])
                self.assertNotIn("\x1b", scrubbed["exception"])
                self.assertIn("\n", scrubbed["exception"])
                self.assertEqual(scrubbed["headers"][1]["password"], "[REDACTED]")
                self.assertNotIn("s3cr3t", scrubbed["headers"][1]["dsn"])
                self.assertTrue(all("secret_set_12345678" not in s for s in scrubbed["tags"]))
                self.assertEqual(scrubbed["loop"]["self"], "[CYCLE]")

    def test_safe_resolve_child_rejects_base_dir_itself(self) -> None:
        skill_ns = _load_namespace(_extract_code_block(SECURE_CODING_SKILL, "def resolve_safe_path("))
        ref_ns = _load_namespace(_extract_code_block(ARCHIVE_REF, "def safe_resolve_child("))
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            inside = base / "inside.txt"
            inside.write_text("ok", encoding="utf-8")
            link = base / "link.txt"
            link.symlink_to(inside)
            for label, fn in (("SKILL.md", skill_ns["resolve_safe_path"]), ("file-handling-and-zip-slip.md", ref_ns["safe_resolve_child"])):
                with self.subTest(source=label):
                    with self.assertRaises(PermissionError):
                        fn(base, ".")
                    with self.assertRaises(ValueError):
                        fn(base, "")
                    with self.assertRaises(ValueError):
                        fn(base, "a\x00b.txt")
                    with self.assertRaises(ValueError):
                        fn(base, str(inside.resolve()))
                    with self.assertRaises(ValueError):
                        fn(base, "/etc/passwd")
                    with self.assertRaises(ValueError):
                        fn(base, "C:\\Windows\\win.ini")
                    with self.assertRaises(PermissionError):
                        fn(base, "link.txt")
                    self.assertEqual(fn(base, "inside.txt"), inside.resolve())


class TestPhase2SecurityCompanionConsistency(unittest.TestCase):
    """Regression tests for Phase 2 security & companion-file consistency fixes."""

    def test_rls_companion_matches_nullif_pattern_and_tx_guard(self) -> None:
        skill_text = (REPO_ROOT / "skills/08-security/python-database-security/SKILL.md").read_text(encoding="utf-8")
        ref_text = (
            REPO_ROOT / "skills/08-security/python-database-security/references/postgresql-rls-and-least-privilege.md"
        ).read_text(encoding="utf-8")
        for label, txt in (("SKILL.md", skill_text), ("postgresql-rls-and-least-privilege.md", ref_text)):
            with self.subTest(source=label):
                self.assertIn("NULLIF(current_setting('app.current_tenant_id', true), '')::uuid", txt)
                self.assertNotIn("current_setting('app.current_tenant_id', true)::uuid", txt)

        fake_sa = types.ModuleType("sqlalchemy")
        fake_sa.text = lambda s: s  # type: ignore[attr-defined]
        fake_orm = types.ModuleType("sqlalchemy.orm")
        fake_orm.Session = object  # type: ignore[attr-defined]
        ns = _load_namespace(
            _extract_code_block(
                REPO_ROOT / "skills/08-security/python-database-security/SKILL.md",
                "def set_transaction_tenant(",
            ),
            extra_modules={"sqlalchemy": fake_sa, "sqlalchemy.orm": fake_orm},
        )
        set_tx = ns["set_transaction_tenant"]

        class _FakeSession:
            def __init__(self, in_tx: bool) -> None:
                self._in_tx = in_tx
                self.calls: list[tuple[object, object]] = []

            def in_transaction(self) -> bool:
                return self._in_tx

            def execute(self, stmt: object, params: object) -> None:
                self.calls.append((stmt, params))

        with self.assertRaises(RuntimeError):
            set_tx(_FakeSession(False), "12345678-1234-5678-1234-567812345678")  # type: ignore[operator]
        with self.assertRaises(ValueError):
            set_tx(_FakeSession(True), "not-a-uuid")  # type: ignore[operator]
        good = _FakeSession(True)
        set_tx(good, "12345678-1234-5678-1234-567812345678")  # type: ignore[operator]
        self.assertEqual(len(good.calls), 1)

    def test_redirect_sanitizers_reject_del_control_and_external_hosts(self) -> None:
        self.assertNotIn("def is_safe_relative_redirect(", SSRF_SKILL.read_text(encoding="utf-8"))
        ref_ns = _load_namespace(_extract_code_block(SSRF_REF, "def sanitize_redirect_path("))
        is_safe = ref_ns["is_safe_relative_redirect"]
        sanitize = ref_ns["sanitize_redirect_path"]

        for bad in ("/\x7fevil.com", "/\t/evil.com", "\r\n/ok", "//evil.com", "/\\evil.com", "https://evil.com"):
            with self.subTest(bad=bad):
                self.assertFalse(is_safe(bad))  # type: ignore[operator]
                self.assertEqual(sanitize(bad), "/")  # type: ignore[operator]

        self.assertTrue(is_safe("/dashboard?tab=billing"))  # type: ignore[operator]
        self.assertEqual(sanitize("/dashboard?tab=billing"), "/dashboard?tab=billing")  # type: ignore[operator]

        dast_ref = (
            REPO_ROOT / "skills/08-security/python-security-testing-and-review/references/dast-fuzzing-and-poc-triage.md"
        ).read_text(encoding="utf-8")
        self.assertIn("ord(ch) == 127", dast_ref)

    def test_cli_developer_json_dumps_no_color_and_click_runner(self) -> None:
        import os

        cli_skill = REPO_ROOT / "extensions/python-cli-developer/SKILL.md"
        cli_ref = REPO_ROOT / "extensions/python-cli-developer/references/python-cli-patterns.md"
        fake_typer = types.ModuleType("typer")

        class _FakeTyper:
            def __init__(self, **kw: object) -> None:
                pass

            def command(self):
                return lambda fn: fn

        fake_typer.Typer = _FakeTyper  # type: ignore[attr-defined]
        fake_typer.Option = lambda default, *a, **kw: default  # type: ignore[attr-defined]
        ns = _load_namespace(
            _extract_code_block(cli_skill, "def color_enabled("),
            extra_modules={"typer": fake_typer},
        )
        with mock.patch.dict(os.environ, {"NO_COLOR": ""}, clear=False), mock.patch("sys.stdout.isatty", return_value=True):
            self.assertTrue(ns["color_enabled"]())  # type: ignore[operator]
        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}, clear=False), mock.patch("sys.stdout.isatty", return_value=True):
            self.assertFalse(ns["color_enabled"]())  # type: ignore[operator]

        buf = io.StringIO()
        injection = 'prod", "admin": true, "x": "'
        with mock.patch("sys.stdout", buf):
            ns["check"](injection, ns["OutputFormat"].JSON)  # type: ignore[operator,attr-defined]
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed, {"target": injection, "ok": True})
        self.assertNotIn("admin", parsed)

        ref_text = cli_ref.read_text(encoding="utf-8")
        self.assertNotIn("CliRunner(mix_stderr", ref_text)
        self.assertIn("runner = CliRunner()", ref_text)
        self.assertIn("json.loads(result.stdout)", ref_text)

    def test_subprocess_git_commit_allows_hyphenated_branch_and_blocks_injection(self) -> None:
        import subprocess

        subproc_ref = REPO_ROOT / "skills/08-security/python-secure-coding/references/subprocess-and-injection.md"
        ns = _load_namespace(_extract_code_block(subproc_ref, "def show_git_commit("))
        show_git_commit = ns["show_git_commit"]

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-q", "-b", "release-1", str(repo)], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
            (repo / "hello.txt").write_text("hi\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "hello.txt"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "init"], check=True)

            out = show_git_commit(repo, "release-1")  # type: ignore[operator]
            self.assertIn("hello.txt", out)

            for bad_ref in ("--output=evil", "-n1", "HEAD..main", "HEAD@{0}"):
                with self.subTest(bad_ref=bad_ref):
                    with self.assertRaises(ValueError):
                        show_git_commit(repo, bad_ref)  # type: ignore[operator]

    def test_auth_argon2_limits_verification_error_and_api_key_non_ascii(self) -> None:
        auth_skill = REPO_ROOT / "skills/08-security/python-auth-and-access-control/SKILL.md"
        auth_ref = REPO_ROOT / "skills/08-security/python-auth-and-access-control/references/sessions-rbac-and-revalidation.md"

        fake_argon2 = types.ModuleType("argon2")
        fake_exc = types.ModuleType("argon2.exceptions")

        class _VerificationError(Exception):
            pass

        class _InvalidHashError(_VerificationError):
            pass

        class _FakeHasher:
            def hash(self, pw: str) -> str:
                return f"$argon2id$v=19$hash:{pw}"

            def verify(self, stored: str, cand: str) -> bool:
                if not stored.startswith("$argon2id$"):
                    raise _InvalidHashError("corrupt")
                if stored == f"$argon2id$v=19$hash:{cand}":
                    return True
                raise _VerificationError("mismatch")

            def check_needs_rehash(self, stored: str) -> bool:
                return "old" in stored

        fake_argon2.PasswordHasher = _FakeHasher  # type: ignore[attr-defined]
        fake_exc.VerificationError = _VerificationError  # type: ignore[attr-defined]
        ns = _load_namespace(
            _extract_code_block(auth_skill, "def verify_password("),
            extra_modules={"argon2": fake_argon2, "argon2.exceptions": fake_exc},
        )
        with self.assertRaises(ValueError):
            ns["hash_password"]("a" * 2048)  # type: ignore[operator]
        h = ns["hash_password"]("correct horse battery staple")  # type: ignore[operator]
        self.assertTrue(ns["verify_password"](h, "correct horse battery staple"))  # type: ignore[operator]
        self.assertFalse(ns["verify_password"]("corrupt-hash", "correct horse battery staple"))  # type: ignore[operator]
        self.assertFalse(ns["verify_password"](h, "x" * 2048))  # type: ignore[operator]
        self.assertTrue(ns["needs_rehash"]("$argon2id$old"))  # type: ignore[operator]

        ref_ns = _load_namespace(_extract_code_block(auth_ref, "def verify_stored_api_key_hash("))
        self.assertFalse(ref_ns["verify_stored_api_key_hash"]("secret-key", "café-non-ascii"))  # type: ignore[operator]
        skill_api_ns = _load_namespace(_extract_code_block(auth_skill, "def verify_api_key("))
        self.assertFalse(skill_api_ns["verify_api_key"](None, None))  # type: ignore[operator]
        self.assertTrue(skill_api_ns["verify_api_key"]("k-123", "k-123"))  # type: ignore[operator]

    def test_background_jobs_companion_lease_claim_and_celery_config(self) -> None:
        bg_skill = (REPO_ROOT / "skills/03-async/python-background-jobs/SKILL.md").read_text(encoding="utf-8")
        bg_ref = (
            REPO_ROOT / "skills/03-async/python-background-jobs/references/celery-dramatiq-arq.md"
        ).read_text(encoding="utf-8")
        self.assertNotIn("WHERE id=:id AND status='queued'", bg_ref)
        self.assertIn("lease_until <", bg_ref)
        self.assertIn("broker_transport_options", bg_skill)
        self.assertIn("broker_transport_options", bg_ref)
        self.assertIn('event_serializer="json"', bg_ref)

    def test_fail_closed_rfc9457_uses_route_template_and_incident_urn(self) -> None:
        rfc_ref = (
            REPO_ROOT / "skills/08-security/python-security-logging-and-errors/references/fail-closed-rfc9457.md"
        ).read_text(encoding="utf-8")
        self.assertNotIn("path=request.url.path", rfc_ref)
        self.assertNotIn('urn:uuid:{correlation_id}', rfc_ref)
        self.assertIn('urn:incident:{correlation_id}', rfc_ref)
        self.assertIn("ServerErrorMiddleware", rfc_ref)

    def test_django_auth_companion_fail_closed_with_owner_check_and_pyjwt_crypto(self) -> None:
        dj_ref = (REPO_ROOT / "skills/02-architecture/django-expert/references/authentication.md").read_text(encoding="utf-8")
        self.assertIn("PyJWT[crypto]", dj_ref)

        fake_rf = types.ModuleType("rest_framework")

        class _BasePerm:
            pass

        class _Perms:
            BasePermission = _BasePerm
            SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
            IsAdminUser = type("IsAdminUser", (), {})
            IsAuthenticated = type("IsAuthenticated", (), {})
            AllowAny = type("AllowAny", (), {})

        class _ViewSets:
            ModelViewSet = object

        fake_rf.permissions = _Perms  # type: ignore[attr-defined]
        fake_rf.viewsets = _ViewSets  # type: ignore[attr-defined]
        ns = _load_namespace(
            _extract_code_block(
                REPO_ROOT / "skills/02-architecture/django-expert/references/authentication.md",
                "class ProductViewSet(",
            ),
            extra_modules={"rest_framework": fake_rf},
        )
        vs = ns["ProductViewSet"]()  # type: ignore[operator]
        vs.action = "export_admin_report"
        perm_types = [type(p).__name__ for p in vs.get_permissions()]
        self.assertEqual(perm_types, ["IsAuthenticated", "IsOwnerOrReadOnly"])
        vs.action = "list"
        self.assertEqual([type(p).__name__ for p in vs.get_permissions()], ["AllowAny"])
        vs.action = "destroy"
        self.assertEqual([type(p).__name__ for p in vs.get_permissions()], ["IsAdminUser"])


class TestP0RegressionGuards(unittest.TestCase):
    """Regression guards for P0 remediation issues (REG-01 through REG-04)."""

    def test_observability_middleware_reads_route_after_call_next_and_sanitizes_request_id(self) -> None:
        import asyncio

        obs_ref = REPO_ROOT / "skills/05-debugging-and-errors/python-observability/references/structlog-metrics-otel.md"
        code = _extract_code_block(obs_ref, "async def bind_request_context(")
        bound_calls: list[dict[str, object]] = []
        logged: list[tuple[str, dict[str, object]]] = []
        clear_count = 0

        class _FakeContextVars:
            @staticmethod
            def clear_contextvars() -> None:
                nonlocal clear_count
                clear_count += 1

            @staticmethod
            def bind_contextvars(**kw: object) -> None:
                bound_calls.append(dict(kw))

        class _FakeLogger:
            def info(self, event: str, **kw: object) -> None:
                logged.append((event, dict(kw)))

        fake_structlog = types.ModuleType("structlog")
        fake_structlog.contextvars = _FakeContextVars  # type: ignore[attr-defined]
        fake_structlog.get_logger = lambda *a, **kw: _FakeLogger()  # type: ignore[attr-defined]
        ns = _load_namespace(code, extra_modules={"structlog": fake_structlog})
        bind_request_context = ns["bind_request_context"]

        # 1. Route populated inside call_next must be captured (not "unmatched"), and CRLF X-Request-ID rejected.
        req = types.SimpleNamespace(
            headers={"X-Request-ID": "bad\r\nSet-Cookie: evil\x1b[31m"},
            method="GET",
            scope={},
        )
        resp = types.SimpleNamespace(headers={}, status_code=200)

        async def _call_next(r: object) -> object:
            r.scope["route"] = types.SimpleNamespace(path="/api/v1/orders/{order_id}")  # type: ignore[attr-defined]
            return resp

        returned = asyncio.run(bind_request_context(req, _call_next))  # type: ignore[operator]
        self.assertIs(returned, resp)
        self.assertNotIn("\r", resp.headers["X-Request-ID"])
        self.assertNotIn("\n", resp.headers["X-Request-ID"])
        self.assertRegex(resp.headers["X-Request-ID"], r"^[A-Za-z0-9._-]{1,64}$")
        self.assertTrue(
            any(c.get("route") == "/api/v1/orders/{order_id}" for c in bound_calls),
            f"Expected matched route after call_next, got bound_calls={bound_calls}",
        )
        self.assertFalse(any(c.get("route") == "unmatched" for c in bound_calls))
        self.assertEqual(clear_count, 2)

        # 2. clear_contextvars() still runs in finally when call_next raises.
        clear_count = 0
        req_err = types.SimpleNamespace(headers={"X-Request-ID": "ok-id_1"}, method="POST", scope={})

        async def _boom(r: object) -> object:
            raise RuntimeError("boom")

        with self.assertRaises(RuntimeError):
            asyncio.run(bind_request_context(req_err, _boom))  # type: ignore[operator]
        self.assertEqual(clear_count, 2)

    def test_temporal_testing_snippet_imports_activity_and_companion_documents_defn(self) -> None:
        skill_path = REPO_ROOT / "extensions/temporal-python-testing/SKILL.md"
        ref_path = REPO_ROOT / "extensions/temporal-python-testing/references/temporal-testing-patterns.md"
        code = _extract_code_block(skill_path, "async def fake_charge_activity(")

        registered: list[str | None] = []
        fake_pytest = types.ModuleType("pytest")
        fake_pytest.fixture = lambda fn: fn  # type: ignore[attr-defined]
        fake_temporalio = types.ModuleType("temporalio")
        fake_activity = types.ModuleType("temporalio.activity")

        def _fake_defn(*, name: str | None = None):
            registered.append(name)
            return lambda fn: fn

        fake_activity.defn = _fake_defn  # type: ignore[attr-defined]
        fake_temporalio.activity = fake_activity  # type: ignore[attr-defined]
        fake_testing = types.ModuleType("temporalio.testing")
        fake_testing.ActivityEnvironment = object  # type: ignore[attr-defined]
        fake_testing.WorkflowEnvironment = object  # type: ignore[attr-defined]
        fake_worker = types.ModuleType("temporalio.worker")
        fake_worker.Worker = object  # type: ignore[attr-defined]

        ns = _load_namespace(
            code,
            extra_modules={
                "pytest": fake_pytest,
                "temporalio": fake_temporalio,
                "temporalio.activity": fake_activity,
                "temporalio.testing": fake_testing,
                "temporalio.worker": fake_worker,
            },
        )
        self.assertIn("fake_charge_activity", ns)
        self.assertEqual(registered, ["charge_card"])
        self.assertIn("@activity.defn(name=", ref_path.read_text(encoding="utf-8"))

    def test_nanobind_gradual_porting_throws_error_already_set(self) -> None:
        api_map = (REPO_ROOT / "native-extensions/pybind11-to-nanobind/reference/api-map.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("if (!nb::register_module(m.ptr())) throw py::error_already_set();", api_map)
        self.assertNotIn("if (!nb::register_module(m.ptr())) return;", api_map)

    def test_observability_pure_asgi_request_context_middleware(self) -> None:
        import asyncio

        obs_ref = REPO_ROOT / "skills/05-debugging-and-errors/python-observability/references/structlog-metrics-otel.md"
        code = _extract_code_block(obs_ref, "class RequestContextMiddleware:")
        bound_calls: list[dict[str, object]] = []
        logged: list[tuple[str, dict[str, object]]] = []
        clear_count = 0

        class _FakeContextVars:
            @staticmethod
            def clear_contextvars() -> None:
                nonlocal clear_count
                clear_count += 1

            @staticmethod
            def bind_contextvars(**kw: object) -> None:
                bound_calls.append(dict(kw))

        class _FakeLogger:
            def info(self, event: str, **kw: object) -> None:
                logged.append((event, dict(kw)))

        fake_structlog = types.ModuleType("structlog")
        fake_structlog.contextvars = _FakeContextVars  # type: ignore[attr-defined]
        fake_structlog.get_logger = lambda *a, **kw: _FakeLogger()  # type: ignore[attr-defined]
        ns = _load_namespace(code, extra_modules={"structlog": fake_structlog})
        RequestContextMiddleware = ns["RequestContextMiddleware"]

        async def _inner(scope, receive, send) -> None:
            scope["route"] = types.SimpleNamespace(path="/api/v1/items/{item_id}")
            await send({"type": "http.response.start", "status": 201, "headers": []})
            await send({"type": "http.response.body", "body": b"{}", "more_body": False})

        sent: list[dict[str, object]] = []

        async def _run() -> None:
            mw = RequestContextMiddleware(_inner)  # type: ignore[operator]
            scope = {
                "type": "http",
                "method": "POST",
                "headers": [(b"x-request-id", b"bad\r\ninject")],
            }
            await mw(scope, lambda: None, lambda msg: sent.append(msg) or asyncio.sleep(0))

        asyncio.run(_run())
        hdrs = dict(sent[0]["headers"])  # type: ignore[arg-type]
        self.assertRegex(hdrs[b"x-request-id"].decode("ascii"), r"^[A-Za-z0-9._-]{1,64}$")
        self.assertTrue(any(c.get("route") == "/api/v1/items/{item_id}" for c in bound_calls))
        self.assertEqual(logged, [("http_request_completed", {"status_code": 201})])
        self.assertEqual(clear_count, 2)

    def test_secrets_config_avoids_forbid_with_shared_run_secrets_and_stays_in_sync(self) -> None:
        secrets_skill_text = (
            REPO_ROOT / "skills/08-security/python-secrets-and-config-security/SKILL.md"
        ).read_text(encoding="utf-8")
        # D-03 deduplication guard: canonical AppSettings lives in references/pydantic-settings-and-secretstr.md.
        self.assertNotIn("class AppSettings(", secrets_skill_text)
        self.assertIn("references/pydantic-settings-and-secretstr.md", secrets_skill_text)

        ref_code = _extract_code_block(
            REPO_ROOT / "skills/08-security/python-secrets-and-config-security/references/pydantic-settings-and-secretstr.md",
            "class AppSettings(",
        )
        self.assertIn("env_file=None", ref_code)
        self.assertIn("frozen=True", ref_code)
        self.assertIn("/run/secrets/myapp", ref_code)
        self.assertNotIn('secrets_dir="/run/secrets"', ref_code)
        self.assertNotIn("type: ignore[call-arg]", ref_code)


class TestWebDevPhase1SecurityCorrections(unittest.TestCase):
    """Phase 1 Web Development Focus P0 security regression tests (AC-1.1, AC-1.2, AC-1.3)."""

    def test_django_viewset_scopes_private_queryset_and_documents_detail_only_object_perms(self) -> None:
        import sys

        dj_skill = REPO_ROOT / "skills/02-architecture/django-expert/SKILL.md"
        dj_ref = REPO_ROOT / "skills/02-architecture/django-expert/references/authentication.md"
        ref_text = dj_ref.read_text(encoding="utf-8")

        # AC-1.1: SIMPLE_JWT must enforce ISSUER and AUDIENCE, and auth ref must document detail-only object perms.
        self.assertIn('"ISSUER":', ref_text)
        self.assertIn('"AUDIENCE":', ref_text)
        self.assertIn("only", ref_text)
        self.assertIn("get_object()", ref_text)
        self.assertIn("detail=False", ref_text)
        self.assertNotIn("create, and custom @action endpoints)\n            # fails closed with authentication and object-ownership enforcement", ref_text)

        # Execute TenantOrderViewSet from django-expert/SKILL.md to prove tenant queryset scoping & perform_create.
        fake_rf = types.ModuleType("rest_framework")

        class _BasePerm:
            pass

        class _Perms:
            BasePermission = _BasePerm
            SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
            IsAuthenticated = type("IsAuthenticated", (), {})
            IsAuthenticatedOrReadOnly = type("IsAuthenticatedOrReadOnly", (), {})

        class _ViewSets:
            ModelViewSet = object

        fake_rf.permissions = _Perms  # type: ignore[attr-defined]
        fake_rf.viewsets = _ViewSets  # type: ignore[attr-defined]

        code = _extract_code_block(dj_skill, "class TenantOrderViewSet(")
        filter_calls: list[dict[str, object]] = []
        save_calls: list[dict[str, object]] = []

        class _FakeQS:
            def select_related(self, *_args: object) -> "_FakeQS":
                return self

            def filter(self, **kwargs: object) -> "_FakeQS":
                filter_calls.append(dict(kwargs))
                return self

            def all(self) -> "_FakeQS":
                return self

        ns: dict[str, object] = {
            "ArticleSerializer": object,
            "OrderSerializer": object,
            "Article": types.SimpleNamespace(objects=_FakeQS()),
            "Order": types.SimpleNamespace(objects=_FakeQS()),
        }
        with mock.patch.dict(sys.modules, {"rest_framework": fake_rf}):
            exec(compile(code, "<django_skill>", "exec"), ns)

        view = ns["TenantOrderViewSet"]()  # type: ignore[operator]
        user = types.SimpleNamespace(id=7, tenant_id="tenant-alpha", is_authenticated=True)
        view.request = types.SimpleNamespace(user=user)
        view.get_queryset()
        self.assertEqual(filter_calls, [{"tenant_id": "tenant-alpha"}])

        serializer = types.SimpleNamespace(save=lambda **kw: save_calls.append(dict(kw)))
        view.perform_create(serializer)
        self.assertEqual(save_calls, [{"author": user, "tenant_id": "tenant-alpha"}])

    def test_csrf_helper_blocks_cross_site_and_mismatched_tokens(self) -> None:
        auth_skill = REPO_ROOT / "skills/08-security/python-auth-and-access-control/SKILL.md"
        auth_ref = REPO_ROOT / "skills/08-security/python-auth-and-access-control/references/sessions-rbac-and-revalidation.md"

        skill_text = auth_skill.read_text(encoding="utf-8")
        self.assertIn("CSRF", skill_text.split("---", 2)[1])
        self.assertIn("CSRF_TRUSTED_ORIGINS", skill_text)

        ns = _load_namespace(_extract_code_block(auth_ref, "def verify_csrf_request("))
        verify_csrf = ns["verify_csrf_request"]
        allowed = frozenset({"https://app.example.com"})

        # Safe methods pass without CSRF tokens
        for safe in ("GET", "HEAD", "OPTIONS"):
            self.assertTrue(
                verify_csrf(
                    method=safe,
                    origin=None,
                    sec_fetch_site=None,
                    expected_token=None,
                    provided_token=None,
                    allowed_origins=allowed,
                )  # type: ignore[operator]
            )

        # Valid same-origin POST with matching token passes
        self.assertTrue(
            verify_csrf(
                method="POST",
                origin="https://app.example.com",
                sec_fetch_site="same-origin",
                expected_token="tok-abc-123",
                provided_token="tok-abc-123",
                allowed_origins=allowed,
            )  # type: ignore[operator]
        )

        # Cross-site, same-site subdomain, untrusted/missing origin, empty allowlist, or bad/missing token MUST fail
        bad_cases = [
            dict(origin="https://app.example.com", sec_fetch_site="cross-site", expected_token="t", provided_token="t", allowed_origins=allowed),
            dict(origin="https://app.example.com", sec_fetch_site="same-site", expected_token="t", provided_token="t", allowed_origins=allowed),
            dict(origin="https://evil.example.com", sec_fetch_site="same-origin", expected_token="t", provided_token="t", allowed_origins=allowed),
            dict(origin=None, sec_fetch_site="same-origin", expected_token="t", provided_token="t", allowed_origins=allowed),
            dict(origin="https://app.example.com", sec_fetch_site="same-origin", expected_token="t", provided_token="wrong", allowed_origins=allowed),
            dict(origin="https://app.example.com", sec_fetch_site="same-origin", expected_token="t", provided_token=None, allowed_origins=allowed),
            dict(origin="https://app.example.com", sec_fetch_site="same-origin", expected_token=None, provided_token="t", allowed_origins=allowed),
            dict(origin="https://app.example.com", sec_fetch_site="same-origin", expected_token="t", provided_token="t", allowed_origins=frozenset()),
        ]
        for idx, kw in enumerate(bad_cases):
            with self.subTest(case=idx):
                self.assertFalse(verify_csrf(method="POST", **kw))  # type: ignore[operator]

    def test_auth_mfa_password_length_and_internal_consistency(self) -> None:
        auth_skill = REPO_ROOT / "skills/08-security/python-auth-and-access-control/SKILL.md"
        jwt_ref = REPO_ROOT / "skills/08-security/python-auth-and-access-control/references/jwt-oauth2-rfc9700-python.md"

        fake_argon2 = types.ModuleType("argon2")
        fake_exc = types.ModuleType("argon2.exceptions")
        fake_exc.VerificationError = Exception  # type: ignore[attr-defined]
        fake_argon2.PasswordHasher = lambda: types.SimpleNamespace(  # type: ignore[attr-defined]
            hash=lambda pw: f"$argon2id${pw}",
            verify=lambda h, p: h == f"$argon2id${p}",
            check_needs_rehash=lambda h: False,
        )
        ns = _load_namespace(
            _extract_code_block(auth_skill, "def hash_password("),
            extra_modules={"argon2": fake_argon2, "argon2.exceptions": fake_exc},
        )
        hash_pw = ns["hash_password"]
        with self.assertRaises(ValueError):
            hash_pw("12345678")  # type: ignore[operator]
        self.assertEqual(hash_pw("12345678", mfa_enforced=True), "$argon2id$12345678")  # type: ignore[operator]
        with self.assertRaises(ValueError):
            hash_pw("1234567", mfa_enforced=True)  # type: ignore[operator]

        skill_text = auth_skill.read_text(encoding="utf-8")
        self.assertIn('"require": ["exp", "iat", "sub", "iss", "aud", "jti"]', skill_text)
        self.assertIn("HMAC-SHA256", jwt_ref.read_text(encoding="utf-8"))
        self.assertIn("Payload.model_validate_json(raw)", SECURE_CODING_SKILL.read_text(encoding="utf-8"))


class TestWebDevPhase2CoreGaps(unittest.TestCase):
    """Executable tests for Phase 2 core web-development additions (AC-2.1, AC-2.3, AC-2.4)."""

    def test_fastapi_asgi_body_limit_and_patch_exclude_unset(self) -> None:
        import asyncio

        mw_ref = REPO_ROOT / "skills/02-architecture/fastapi-expert/references/lifespan-dependencies-and-middleware.md"
        ns = _load_namespace(_extract_code_block(mw_ref, "class MaxBodySizeMiddleware:"))
        MaxBodySizeMiddleware = ns["MaxBodySizeMiddleware"]

        async def _inner_echo(scope, receive, send) -> None:
            chunks = []
            while True:
                msg = await receive()
                chunks.append(msg.get("body", b""))
                if not msg.get("more_body", False):
                    break
            body = b"".join(chunks)
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": body, "more_body": False})

        mw = MaxBodySizeMiddleware(_inner_echo, max_body_bytes=16)  # type: ignore[operator]

        async def _run_request(headers: list[tuple[bytes, bytes]], chunks: list[bytes]) -> int:
            idx = 0
            sent: list[dict[str, object]] = []

            async def _receive() -> dict[str, object]:
                nonlocal idx
                if idx < len(chunks):
                    c = chunks[idx]
                    idx += 1
                    return {"type": "http.request", "body": c, "more_body": idx < len(chunks)}
                return {"type": "http.request", "body": b"", "more_body": False}

            async def _send(message: dict[str, object]) -> None:
                sent.append(message)

            await mw({"type": "http", "headers": headers}, _receive, _send)
            return int(sent[0]["status"])  # type: ignore[arg-type]

        # 1. Valid body passes
        self.assertEqual(asyncio.run(_run_request([(b"content-length", b"5")], [b"hello"])), 200)
        # 2. Declared Content-Length over limit fast-rejects with 413
        self.assertEqual(asyncio.run(_run_request([(b"content-length", b"100")], [b"x" * 100])), 413)
        # 3. Malformed Content-Length returns 400
        self.assertEqual(asyncio.run(_run_request([(b"content-length", b"not-a-num")], [b"x"])), 400)
        # 4. Chunked transfer without Content-Length exceeding limit rejects with 413
        self.assertEqual(asyncio.run(_run_request([], [b"0123456789", b"0123456789"])), 413)

        # Test PATCH exclude_unset helper with stdlib-only pydantic stub (works on bare CI runners)
        patch_ref = REPO_ROOT / "skills/02-architecture/fastapi-expert/references/async-sqlalchemy-uploads-and-testing.md"
        fake_pydantic = types.ModuleType("pydantic")

        class _BaseModel:
            def __init__(self, **kw: object) -> None:
                self._fields_set = set(kw.keys())
                for k, v in kw.items():
                    setattr(self, k, v)

            def model_dump(self, *, exclude_unset: bool = False) -> dict[str, object]:
                if exclude_unset:
                    return {k: getattr(self, k) for k in self._fields_set}
                return dict(self.__dict__)

        fake_pydantic.BaseModel = _BaseModel  # type: ignore[attr-defined]
        fake_pydantic.ConfigDict = lambda **kw: dict(kw)  # type: ignore[attr-defined]
        fake_pydantic.Field = lambda default=None, **kw: default  # type: ignore[attr-defined]
        p_ns = _load_namespace(
            _extract_code_block(patch_ref, "def apply_order_patch("),
            extra_modules={"pydantic": fake_pydantic},
        )
        OrderPatchRequest = p_ns["OrderPatchRequest"]
        apply_order_patch = p_ns["apply_order_patch"]
        original = {"id": "ord-1", "shipping_note": "leave at porch", "priority": 2}
        # Only priority sent: shipping_note untouched
        res1 = apply_order_patch(original, OrderPatchRequest(priority=5))  # type: ignore[operator]
        self.assertEqual(res1, {"id": "ord-1", "shipping_note": "leave at porch", "priority": 5})
        # Explicit None clears shipping_note
        res2 = apply_order_patch(original, OrderPatchRequest(shipping_note=None))  # type: ignore[operator]
        self.assertIsNone(res2["shipping_note"])
        self.assertEqual(res2["priority"], 2)
        # Immutable field rejected
        with self.assertRaises(ValueError):
            apply_order_patch(original, OrderPatchRequest(id="hijack"))  # type: ignore[operator]

    def test_web_cryptography_webhooks_aead_and_multifernet(self) -> None:
        import hashlib
        import hmac
        import importlib.util

        wc_skill = REPO_ROOT / "skills/08-security/python-web-cryptography/SKILL.md"
        wc_ref = REPO_ROOT / "skills/08-security/python-web-cryptography/references/encryption-signing-and-webhooks.md"

        # 1. Pure-stdlib webhook HMAC + timestamp replay checks (single canonical def in SKILL.md per D-03)
        self.assertNotIn("def verify_webhook_signature(", wc_ref.read_text(encoding="utf-8"))
        ns = _load_namespace(_extract_code_block(wc_skill, "def verify_webhook_signature("))
        verify = ns["verify_webhook_signature"]
        secret = b"whsec-test-signing-key-32-bytes!"
        body = b'{"event":"invoice.paid","id":"evt_1"}'
        ts = "1700000000"
        good_sig = hmac.new(secret, f"{ts}.".encode("ascii") + body, hashlib.sha256).hexdigest()

        self.assertTrue(verify(secret, ts, body, good_sig, now=1700000050))  # type: ignore[operator]
        self.assertFalse(verify(secret, ts, body + b" ", good_sig, now=1700000050))  # type: ignore[operator]
        self.assertFalse(verify(secret, ts, body, "0" * 64, now=1700000050))  # type: ignore[operator]
        # H-04: non-ASCII signature header must return False, NEVER raise TypeError
        self.assertFalse(verify(secret, ts, body, "abc\u00e9" + "0" * 60, now=1700000050))  # type: ignore[operator]
        # Strict ASCII digits on timestamp (reject underscores, whitespace, signs)
        for bad_ts in ("bad-ts", "1_700_000_000", "+1700000000", " 1700000000 ", "-1700000000"):
            self.assertFalse(verify(secret, bad_ts, body, good_sig, now=1700000050))  # type: ignore[operator]
        # Replay outside 300s skew window rejected
        self.assertFalse(verify(secret, ts, body, good_sig, now=1700000400))  # type: ignore[operator]
        self.assertFalse(verify(b"", ts, body, good_sig, now=1700000050))  # type: ignore[operator]

        # 2. AESGCM + AAD (incl. delimiter-collision resistance), MultiFernet, HKDF, and signed tokens:
        #    run real `cryptography` when available, plus complete stdlib mocks on bare CI runners.
        if importlib.util.find_spec("cryptography") is not None:
            from cryptography.exceptions import InvalidTag
            from cryptography.fernet import Fernet

            aead_ns = _load_namespace(_extract_code_block(wc_ref, "def encrypt_field_aesgcm("))
            key = b"K" * 32
            enc = aead_ns["encrypt_field_aesgcm"](key, b"ssn-secret", tenant_id="t1", record_id="r1")  # type: ignore[operator]
            self.assertEqual(
                aead_ns["decrypt_field_aesgcm"](key, enc, tenant_id="t1", record_id="r1"),  # type: ignore[operator]
                b"ssn-secret",
            )
            # Cross-tenant, cross-record, and delimiter-collision AAD swaps MUST raise InvalidTag
            with self.assertRaises(InvalidTag):
                aead_ns["decrypt_field_aesgcm"](key, enc, tenant_id="t2", record_id="r1")  # type: ignore[operator]
            with self.assertRaises(InvalidTag):
                aead_ns["decrypt_field_aesgcm"](key, enc, tenant_id="t1", record_id="r2")  # type: ignore[operator]
            enc_pipe = aead_ns["encrypt_field_aesgcm"](key, b"x", tenant_id="t1|record=r1", record_id="r2")  # type: ignore[operator]
            with self.assertRaises(InvalidTag):
                aead_ns["decrypt_field_aesgcm"](key, enc_pipe, tenant_id="t1", record_id="r1|record=r2")  # type: ignore[operator]
            with self.assertRaises(ValueError):
                aead_ns["encrypt_field_aesgcm"](b"short", b"x", tenant_id="t1", record_id="r1")  # type: ignore[operator]
            with self.assertRaises(ValueError):
                aead_ns["decrypt_field_aesgcm"](key, "AAAA", tenant_id="t1", record_id="r1")  # type: ignore[operator]

            fernet_ns = _load_namespace(_extract_code_block(wc_ref, "def build_fernet_ring("))
            with self.assertRaises(ValueError):
                fernet_ns["build_fernet_ring"]([])  # type: ignore[operator]
            k1 = Fernet.generate_key()
            k2 = Fernet.generate_key()
            ring1 = fernet_ns["build_fernet_ring"]([k1])  # type: ignore[operator]
            tok = fernet_ns["encrypt_secret_field"](ring1, "api-token-value")  # type: ignore[operator]
            ring_both = fernet_ns["build_fernet_ring"]([k2, k1])  # type: ignore[operator]
            self.assertEqual(fernet_ns["decrypt_secret_field"](ring_both, tok), "api-token-value")  # type: ignore[operator]
            rotated = fernet_ns["rotate_secret_field"](ring_both, tok)  # type: ignore[operator]
            ring2_only = fernet_ns["build_fernet_ring"]([k2])  # type: ignore[operator]
            self.assertEqual(fernet_ns["decrypt_secret_field"](ring2_only, rotated), "api-token-value")  # type: ignore[operator]

            hkdf_ns = _load_namespace(_extract_code_block(wc_ref, "def derive_subkey("))
            with self.assertRaises(ValueError):
                hkdf_ns["derive_subkey"](b"short", purpose="enc", salt=b"s" * 16)  # type: ignore[operator]
            sub1 = hkdf_ns["derive_subkey"](b"M" * 32, purpose="enc", salt=b"s" * 16)  # type: ignore[operator]
            sub2 = hkdf_ns["derive_subkey"](b"M" * 32, purpose="webhook", salt=b"s" * 16)  # type: ignore[operator]
            self.assertEqual(len(sub1), 32)
            self.assertNotEqual(sub1, sub2)
        else:
            # Complete pure-stdlib mock verification for bare CI runners without `cryptography`
            class _MockInvalidTag(Exception):
                pass

            class _MockAESGCM:
                def __init__(self, key: bytes) -> None:
                    self._key = key

                def encrypt(self, nonce: bytes, data: bytes, aad: bytes | None) -> bytes:
                    tag = hmac.new(self._key, nonce + (aad or b"") + data, hashlib.sha256).digest()
                    return data + tag

                def decrypt(self, nonce: bytes, ct: bytes, aad: bytes | None) -> bytes:
                    data, tag = ct[:-32], ct[-32:]
                    expected = hmac.new(self._key, nonce + (aad or b"") + data, hashlib.sha256).digest()
                    if not hmac.compare_digest(tag, expected):
                        raise _MockInvalidTag("bad tag")
                    return data

            class _MockFernet:
                def __init__(self, key: bytes) -> None:
                    self._key = key

                def encrypt(self, data: bytes) -> bytes:
                    return self._key + b":" + data

                def decrypt(self, token: bytes, ttl: int | None = None) -> bytes:
                    prefix = self._key + b":"
                    if not token.startswith(prefix):
                        raise _MockInvalidTag("wrong key")
                    return token[len(prefix) :]

            class _MockMultiFernet:
                def __init__(self, fernets: list[_MockFernet]) -> None:
                    self._fernets = fernets

                def encrypt(self, data: bytes) -> bytes:
                    return self._fernets[0].encrypt(data)

                def decrypt(self, token: bytes, ttl: int | None = None) -> bytes:
                    for f in self._fernets:
                        try:
                            return f.decrypt(token, ttl=ttl)
                        except _MockInvalidTag:
                            continue
                    raise _MockInvalidTag("no key matched")

                def rotate(self, token: bytes) -> bytes:
                    return self.encrypt(self.decrypt(token))

            class _MockHKDF:
                def __init__(self, algorithm: object, length: int, salt: bytes, info: bytes) -> None:
                    self._len = length
                    self._salt = salt
                    self._info = info

                def derive(self, ikm: bytes) -> bytes:
                    return hmac.new(self._salt, ikm + self._info, hashlib.sha256).digest()[: self._len]

            fake_crypto = types.ModuleType("cryptography")
            fake_fernet = types.ModuleType("cryptography.fernet")
            fake_fernet.Fernet = _MockFernet  # type: ignore[attr-defined]
            fake_fernet.MultiFernet = _MockMultiFernet  # type: ignore[attr-defined]
            fake_hazmat = types.ModuleType("cryptography.hazmat")
            fake_prims = types.ModuleType("cryptography.hazmat.primitives")
            fake_hashes = types.ModuleType("cryptography.hazmat.primitives.hashes")
            fake_hashes.SHA256 = lambda: "sha256"  # type: ignore[attr-defined]
            fake_prims.hashes = fake_hashes  # type: ignore[attr-defined]
            fake_kdf = types.ModuleType("cryptography.hazmat.primitives.kdf")
            fake_hkdf = types.ModuleType("cryptography.hazmat.primitives.kdf.hkdf")
            fake_hkdf.HKDF = _MockHKDF  # type: ignore[attr-defined]
            fake_ciphers = types.ModuleType("cryptography.hazmat.primitives.ciphers")
            fake_aead = types.ModuleType("cryptography.hazmat.primitives.ciphers.aead")
            fake_aead.AESGCM = _MockAESGCM  # type: ignore[attr-defined]
            mods = {
                "cryptography": fake_crypto,
                "cryptography.fernet": fake_fernet,
                "cryptography.hazmat": fake_hazmat,
                "cryptography.hazmat.primitives": fake_prims,
                "cryptography.hazmat.primitives.hashes": fake_hashes,
                "cryptography.hazmat.primitives.kdf": fake_kdf,
                "cryptography.hazmat.primitives.kdf.hkdf": fake_hkdf,
                "cryptography.hazmat.primitives.ciphers": fake_ciphers,
                "cryptography.hazmat.primitives.ciphers.aead": fake_aead,
            }
            aead_ns = _load_namespace(_extract_code_block(wc_ref, "def encrypt_field_aesgcm("), extra_modules=mods)
            key = b"K" * 32
            enc = aead_ns["encrypt_field_aesgcm"](key, b"ssn-secret", tenant_id="t1", record_id="r1")  # type: ignore[operator]
            self.assertEqual(
                aead_ns["decrypt_field_aesgcm"](key, enc, tenant_id="t1", record_id="r1"),  # type: ignore[operator]
                b"ssn-secret",
            )
            with self.assertRaises(_MockInvalidTag):
                aead_ns["decrypt_field_aesgcm"](key, enc, tenant_id="t2", record_id="r1")  # type: ignore[operator]
            enc_pipe = aead_ns["encrypt_field_aesgcm"](key, b"x", tenant_id="t1|record=r1", record_id="r2")  # type: ignore[operator]
            with self.assertRaises(_MockInvalidTag):
                aead_ns["decrypt_field_aesgcm"](key, enc_pipe, tenant_id="t1", record_id="r1|record=r2")  # type: ignore[operator]
            with self.assertRaises(ValueError):
                aead_ns["decrypt_field_aesgcm"](key, "AAAA", tenant_id="t1", record_id="r1")  # type: ignore[operator]

            fernet_ns = _load_namespace(_extract_code_block(wc_ref, "def build_fernet_ring("), extra_modules=mods)
            with self.assertRaises(ValueError):
                fernet_ns["build_fernet_ring"]([])  # type: ignore[operator]
            r1 = fernet_ns["build_fernet_ring"]([b"k1"])  # type: ignore[operator]
            tok = fernet_ns["encrypt_secret_field"](r1, "api-token-value")  # type: ignore[operator]
            r_both = fernet_ns["build_fernet_ring"]([b"k2", b"k1"])  # type: ignore[operator]
            self.assertEqual(fernet_ns["decrypt_secret_field"](r_both, tok), "api-token-value")  # type: ignore[operator]
            rot = fernet_ns["rotate_secret_field"](r_both, tok)  # type: ignore[operator]
            r2 = fernet_ns["build_fernet_ring"]([b"k2"])  # type: ignore[operator]
            self.assertEqual(fernet_ns["decrypt_secret_field"](r2, rot), "api-token-value")  # type: ignore[operator]

            hkdf_ns = _load_namespace(_extract_code_block(wc_ref, "def derive_subkey("), extra_modules=mods)
            with self.assertRaises(ValueError):
                hkdf_ns["derive_subkey"](b"short", purpose="enc", salt=b"s" * 16)  # type: ignore[operator]
            self.assertNotEqual(
                hkdf_ns["derive_subkey"](b"M" * 32, purpose="enc", salt=b"s" * 16),  # type: ignore[operator]
                hkdf_ns["derive_subkey"](b"M" * 32, purpose="webhook", salt=b"s" * 16),  # type: ignore[operator]
            )

    def test_phase2_async_ssrf_security_headers_upload_cap_and_href_sanitizer(self) -> None:
        import asyncio
        import socket

        # 1. Async SSRF helper (combines sync helpers + async block from SSRF_REF)
        sync_code = _extract_code_block(SSRF_REF, "def safe_fetch_json(")
        async_code = _extract_code_block(SSRF_REF, "async def async_safe_fetch_json(")
        fake_httpx = types.ModuleType("httpx")
        fake_httpx.Timeout = lambda *a, **kw: None  # type: ignore[attr-defined]

        class _FakeAsyncResp:
            def __init__(self, chunks: list[bytes], headers: dict[str, str] | None = None, status: int = 200) -> None:
                self._chunks = chunks
                self.headers = headers or {}
                self.status_code = status

            def raise_for_status(self) -> None:
                if self.status_code >= 400:
                    raise RuntimeError(f"HTTP {self.status_code}")

            async def aiter_raw(self, chunk_size: int = 65536):
                for c in self._chunks:
                    yield c

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return None

        class _FakeAsyncClient:
            def __init__(self, resp: _FakeAsyncResp, *, follow_redirects: bool = False) -> None:
                self._resp = resp
                self.follow_redirects = follow_redirects
                self.stream_calls: list[dict[str, object]] = []
                self.closed = False

            def stream(self, method: str, url: str, headers=None, **kwargs):
                self.stream_calls.append({"method": method, "url": url, "headers": headers, **kwargs})
                return self._resp

            async def aclose(self) -> None:
                self.closed = True

        created_clients: list[_FakeAsyncClient] = []

        def _fake_async_client_factory(**kw: object) -> _FakeAsyncClient:
            c = _FakeAsyncClient(_FakeAsyncResp([b'{"owned":true}']), follow_redirects=bool(kw.get("follow_redirects", False)))
            created_clients.append(c)
            return c

        fake_httpx.AsyncClient = _fake_async_client_factory  # type: ignore[attr-defined]
        ns = _load_namespace(sync_code + "\n" + async_code, extra_modules={"httpx": fake_httpx})
        async_fetch = ns["async_safe_fetch_json"]

        async def _run_ssrf_cases() -> None:
            loop = asyncio.get_running_loop()
            allowed = frozenset({"api.example.com"})

            # Private/metadata IP blocked
            async def _fake_private_dns(*a, **kw):
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]

            with mock.patch.object(loop, "getaddrinfo", side_effect=_fake_private_dns):
                with self.assertRaises(ValueError):
                    await async_fetch(
                        "https://api.example.com/data",
                        allowed,
                        client=_FakeAsyncClient(_FakeAsyncResp([b"{}"])),
                    )

            # Valid public IP + JSON passes; redirect/header/size/owned-client checks all enforced
            async def _fake_public_dns(*a, **kw):
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

            with mock.patch.object(loop, "getaddrinfo", side_effect=_fake_public_dns):
                # H-03: caller-supplied client with follow_redirects=True MUST be rejected
                with self.assertRaises(ValueError):
                    await async_fetch(
                        "https://api.example.com/data",
                        allowed,
                        client=_FakeAsyncClient(_FakeAsyncResp([b"{}"]), follow_redirects=True),
                    )
                c_ok = _FakeAsyncClient(_FakeAsyncResp([b'{"ok":', b"true}"]))
                data = await async_fetch("https://api.example.com/data", allowed, client=c_ok, max_bytes=128)
                self.assertEqual(data, {"ok": True})
                self.assertFalse(c_ok.stream_calls[0]["follow_redirects"])
                self.assertFalse(c_ok.closed)
                # client=None owns and closes its temporary client
                owned_data = await async_fetch("https://api.example.com/data", allowed, max_bytes=128)
                self.assertEqual(owned_data, {"owned": True})
                self.assertTrue(created_clients[-1].closed)
                # 3xx, gzip Content-Encoding, malformed/oversized Content-Length, and oversized stream rejected
                for bad_resp in (
                    _FakeAsyncResp([b"{}"], status=302),
                    _FakeAsyncResp([b"{}"], headers={"Content-Encoding": "gzip"}),
                    _FakeAsyncResp([b"{}"], headers={"Content-Length": "not-a-number"}),
                    _FakeAsyncResp([b"{}"], headers={"Content-Length": "9999"}),
                    _FakeAsyncResp([b"x" * 64, b"y" * 64]),
                ):
                    with self.assertRaises(ValueError):
                        await async_fetch(
                            "https://api.example.com/data",
                            allowed,
                            client=_FakeAsyncClient(bad_resp),
                            max_bytes=100,
                        )

        asyncio.run(_run_ssrf_cases())

        # 2. Pure ASGI SecurityHeadersMiddleware
        hdr_ns = _load_namespace(_extract_code_block(SSRF_REF, "class SecurityHeadersMiddleware:"))
        SecurityHeadersMiddleware = hdr_ns["SecurityHeadersMiddleware"]

        async def _inner_ok(scope, receive, send) -> None:
            await send({"type": "http.response.start", "status": 200, "headers": [(b"x-frame-options", b"SAMEORIGIN")]})
            await send({"type": "http.response.body", "body": b"{}", "more_body": False})

        sent_msgs: list[dict[str, object]] = []

        async def _run_hdr_mw() -> None:
            mw = SecurityHeadersMiddleware(_inner_ok)  # type: ignore[operator]
            await mw({"type": "http"}, lambda: None, lambda m: sent_msgs.append(m) or asyncio.sleep(0))

        asyncio.run(_run_hdr_mw())
        hdrs = dict(sent_msgs[0]["headers"])  # type: ignore[arg-type]
        self.assertEqual(hdrs[b"x-content-type-options"], b"nosniff")
        # Existing header preserved without duplicate
        self.assertEqual(hdrs[b"x-frame-options"], b"SAMEORIGIN")
        self.assertIn(b"default-src 'none'", hdrs[b"content-security-policy"])

        # 3. Streaming bounded upload reader
        file_handling_ref = REPO_ROOT / "skills/08-security/python-secure-coding/references/file-handling-and-zip-slip.md"
        up_ns = _load_namespace(_extract_code_block(file_handling_ref, "def read_bounded_upload("))
        read_bounded_upload = up_ns["read_bounded_upload"]
        self.assertEqual(read_bounded_upload(io.BytesIO(b"hello world"), max_bytes=32), b"hello world")  # type: ignore[operator]
        with self.assertRaises(ValueError):
            read_bounded_upload(io.BytesIO(b"A" * 200), max_bytes=100)  # type: ignore[operator]

        # 4. href URL-scheme XSS sanitizer
        subproc_ref = REPO_ROOT / "skills/08-security/python-secure-coding/references/subprocess-and-injection.md"
        href_ns = _load_namespace(_extract_code_block(subproc_ref, "def is_safe_href_url("))
        is_safe_href = href_ns["is_safe_href_url"]
        for safe in ("https://example.com/docs?q=1", "http://example.com", "/profile/42"):
            self.assertTrue(is_safe_href(safe), f"Expected safe: {safe}")  # type: ignore[operator]
        for bad in (
            "javascript:alert(1)",
            "  JaVaScRiPt:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox(1)",
            "//evil.example.com/phish",
            "/\\evil.example.com",
            "\r\nhttps://example.com/",
            "https://example.com/\r\nSet-Cookie: a=1",
            "",
        ):
            self.assertFalse(is_safe_href(bad), f"Expected unsafe: {bad}")  # type: ignore[operator]

    def test_post_audit_high_and_medium_regressions(self) -> None:
        import asyncio
        import base64
        import importlib.util

        # H-01: DUMMY_ARGON2_HASH must be a syntactically valid RFC 9106 PHC Argon2id hash
        auth_ref = REPO_ROOT / "skills/08-security/python-auth-and-access-control/references/sessions-rbac-and-revalidation.md"
        reset_ns = _load_namespace(_extract_code_block(auth_ref, "DUMMY_ARGON2_HASH ="))
        dummy_hash = str(reset_ns["DUMMY_ARGON2_HASH"])
        parts = dummy_hash.split("$")
        self.assertEqual(len(parts), 6)
        self.assertEqual(parts[1], "argon2id")
        salt_b64, tag_b64 = parts[4], parts[5]
        salt_raw = base64.b64decode(salt_b64 + "=" * (-len(salt_b64) % 4))
        tag_raw = base64.b64decode(tag_b64 + "=" * (-len(tag_b64) % 4))
        self.assertEqual(len(salt_raw), 16)
        self.assertEqual(len(tag_raw), 32)
        if importlib.util.find_spec("argon2") is not None:
            from argon2 import PasswordHasher
            from argon2.exceptions import VerifyMismatchError

            with self.assertRaises(VerifyMismatchError):
                PasswordHasher().verify(dummy_hash, "wrong-candidate-password")

        # H-02: revoke_all_user_sessions handles bytes (default decode_responses=False) AND str
        fake_fastapi = types.ModuleType("fastapi")
        fake_fastapi.Response = object  # type: ignore[attr-defined]
        sess_ns = _load_namespace(
            _extract_code_block(auth_ref, "async def revoke_all_user_sessions("),
            extra_modules={"fastapi": fake_fastapi},
        )
        revoke_all = sess_ns["revoke_all_user_sessions"]

        class _FakeRedis:
            def __init__(self, members: set[object]) -> None:
                self._members = members
                self.deleted: list[str] = []

            async def smembers(self, key: str) -> set[object]:
                return self._members

            async def delete(self, *keys: str) -> None:
                self.deleted.extend(keys)

        r_bytes = _FakeRedis({b"sid-1", b"sid-2"})
        asyncio.run(revoke_all(r_bytes, "u-42"))  # type: ignore[operator]
        self.assertIn("sess:sid-1", r_bytes.deleted)
        self.assertIn("sess:sid-2", r_bytes.deleted)
        self.assertIn("user_sessions:u-42", r_bytes.deleted)
        self.assertFalse(any("b'" in k for k in r_bytes.deleted))

        r_str = _FakeRedis({"sid-3"})
        asyncio.run(revoke_all(r_str, "u-99"))  # type: ignore[operator]
        self.assertIn("sess:sid-3", r_str.deleted)

        # M-08: DRF RFC 9457 exception handler preserves WWW-Authenticate, Retry-After, Allow
        rfc_ref = REPO_ROOT / "skills/08-security/python-security-logging-and-errors/references/fail-closed-rfc9457.md"
        fake_structlog = types.ModuleType("structlog")
        fake_structlog.get_logger = lambda: mock.MagicMock()  # type: ignore[attr-defined]
        fake_django = types.ModuleType("django")
        fake_dviews = types.ModuleType("django.views")
        fake_ddec = types.ModuleType("django.views.decorators")
        fake_ddebug = types.ModuleType("django.views.decorators.debug")
        fake_ddebug.sensitive_post_parameters = lambda *a: (lambda fn: fn)  # type: ignore[attr-defined]
        fake_ddebug.sensitive_variables = lambda *a: (lambda fn: fn)  # type: ignore[attr-defined]
        fake_drf = types.ModuleType("rest_framework")
        fake_drf_resp = types.ModuleType("rest_framework.response")
        fake_drf_views = types.ModuleType("rest_framework.views")

        class _FakeDRFResponse:
            def __init__(self, data, status=200, headers=None, content_type=None, status_text="Too Many Requests"):
                self.data = data
                self.status_code = status
                self.headers = headers or {}
                self.content_type = content_type
                self.status_text = status_text

        fake_drf_resp.Response = _FakeDRFResponse  # type: ignore[attr-defined]
        fake_drf_views.exception_handler = lambda exc, ctx: _FakeDRFResponse(  # type: ignore[attr-defined]
            {"detail": "throttled"},
            status=429,
            headers={"Retry-After": "60", "WWW-Authenticate": "Bearer", "X-Internal-Secret": "drop"},
        )
        drf_ns = _load_namespace(
            _extract_code_block(rfc_ref, "def rfc9457_drf_exception_handler("),
            extra_modules={
                "structlog": fake_structlog,
                "django": fake_django,
                "django.views": fake_dviews,
                "django.views.decorators": fake_ddec,
                "django.views.decorators.debug": fake_ddebug,
                "rest_framework": fake_drf,
                "rest_framework.response": fake_drf_resp,
                "rest_framework.views": fake_drf_views,
            },
        )
        out_resp = drf_ns["rfc9457_drf_exception_handler"](RuntimeError("x"), {})  # type: ignore[operator]
        self.assertEqual(out_resp.headers["Retry-After"], "60")
        self.assertEqual(out_resp.headers["WWW-Authenticate"], "Bearer")
        self.assertNotIn("X-Internal-Secret", out_resp.headers)

        # L-02: resolve_safe_path & safe_resolve_child reject Windows drive-relative paths & intermediate symlinks
        sc_skill = REPO_ROOT / "skills/08-security/python-secure-coding/SKILL.md"
        fh_ref = REPO_ROOT / "skills/08-security/python-secure-coding/references/file-handling-and-zip-slip.md"
        fn_skill = _load_namespace(_extract_code_block(sc_skill, "def resolve_safe_path("))["resolve_safe_path"]
        fn_ref = _load_namespace(_extract_code_block(fh_ref, "def safe_resolve_child("))["safe_resolve_child"]
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "uploads"
            real_sub = base / "real"
            real_sub.mkdir(parents=True)
            (real_sub / "ok.txt").write_text("ok", encoding="utf-8")
            (base / "symdir").symlink_to(real_sub)
            for fn in (fn_skill, fn_ref):
                with self.assertRaises(ValueError):
                    fn(base, "C:evil.txt")  # type: ignore[operator]
                with self.assertRaises(PermissionError):
                    fn(base, "symdir/ok.txt")  # type: ignore[operator]

        # M-11: MaxBodySizeMiddleware edge branches (<=0, negative CL, spoofed CL, non-HTTP scope)
        mw_ref = REPO_ROOT / "skills/02-architecture/fastapi-expert/references/lifespan-dependencies-and-middleware.md"
        mw_ns = _load_namespace(_extract_code_block(mw_ref, "class MaxBodySizeMiddleware:"))
        MaxBodySizeMiddleware = mw_ns["MaxBodySizeMiddleware"]
        with self.assertRaises(ValueError):
            MaxBodySizeMiddleware(lambda s, r, snd: asyncio.sleep(0), max_body_bytes=0)  # type: ignore[operator]
        lifespan_called: list[str] = []

        async def _inner(scope, receive, send):
            if scope["type"] != "http":
                lifespan_called.append(scope["type"])
                return
            while True:
                msg = await receive()
                if not msg.get("more_body", False):
                    break
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok", "more_body": False})

        mw = MaxBodySizeMiddleware(_inner, max_body_bytes=8)  # type: ignore[operator]
        asyncio.run(mw({"type": "lifespan"}, lambda: asyncio.sleep(0), lambda m: asyncio.sleep(0)))
        self.assertEqual(lifespan_called, ["lifespan"])

        async def _send_req(headers, chunks):
            sent = []
            idx = 0

            async def _recv():
                nonlocal idx
                if idx < len(chunks):
                    c = chunks[idx]
                    idx += 1
                    return {"type": "http.request", "body": c, "more_body": idx < len(chunks)}
                return {"type": "http.request", "body": b"", "more_body": False}

            async def _snd(m):
                sent.append(m)

            await mw({"type": "http", "headers": headers}, _recv, _snd)
            return int(sent[0]["status"])

        self.assertEqual(asyncio.run(_send_req([(b"content-length", b"-1")], [b"a"])), 400)
        self.assertEqual(asyncio.run(_send_req([(b"content-length", b"4")], [b"12345", b"67890"])), 413)

    def test_read_only_audit_webdev_security_fixes(self) -> None:
        import asyncio
        import time

        # 1. _DSN_CRED_RE ReDoS fixed + camelCase & prefixed PII/session redaction (preserving safe meta keys)
        log_skill = REPO_ROOT / "skills/08-security/python-security-logging-and-errors/SKILL.md"
        red_ns = _load_namespace(_extract_code_block(log_skill, "def redact_sensitive_fields("))
        redact = red_ns["redact_sensitive_fields"]

        big_blob = "A" * 50_000
        t0 = time.monotonic()
        ev = redact(None, "info", {"payload": big_blob, "dsn": "postgresql+asyncpg://app:supersecret@db:5432/prod"})  # type: ignore[operator]
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.5, f"Redactor took {elapsed:.2f}s on 50KB input (possible ReDoS)")
        self.assertEqual(ev["payload"], big_blob)
        self.assertEqual(ev["dsn"], "postgresql+asyncpg://[REDACTED]@db:5432/prod")

        ev_keys = redact(  # type: ignore[operator]
            None,
            "info",
            {
                "accessToken": "tok-1",
                "clientSecret": "sec-2",
                "userPassword": "pw-3",
                "privateKey": "pk-4",
                "csrfToken": "csrf-5",
                "sessionId": "sid-6",
                "user_session_id": "sid-7",
                "user_jwt": "jwt-8",
                "user_email": "alice@example.com",
                "customerEmail": "bob@example.com",
                "phone_number": "+15551234567",
                "billing_card_number": "4111-1111",
                # Web-dev debug fields that MUST remain readable
                "email_verified": True,
                "email_sent": True,
                "token_count": 42,
                "max_tokens": 1024,
            },
        )
        for secret_key in (
            "accessToken",
            "clientSecret",
            "userPassword",
            "privateKey",
            "csrfToken",
            "sessionId",
            "user_session_id",
            "user_jwt",
            "user_email",
            "customerEmail",
            "phone_number",
            "billing_card_number",
        ):
            self.assertEqual(ev_keys[secret_key], "[REDACTED]", f"Key {secret_key!r} was not redacted")
        self.assertTrue(ev_keys["email_verified"])
        self.assertTrue(ev_keys["email_sent"])
        self.assertEqual(ev_keys["token_count"], 42)
        self.assertEqual(ev_keys["max_tokens"], 1024)

        # 2. resolve_safe_path & safe_resolve_child block nonexistent/../symlink bypass
        sc_skill = REPO_ROOT / "skills/08-security/python-secure-coding/SKILL.md"
        fh_ref = REPO_ROOT / "skills/08-security/python-secure-coding/references/file-handling-and-zip-slip.md"
        fn_skill = _load_namespace(_extract_code_block(sc_skill, "def resolve_safe_path("))["resolve_safe_path"]
        fn_ref = _load_namespace(_extract_code_block(fh_ref, "def safe_resolve_child("))["safe_resolve_child"]
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "uploads"
            base.mkdir()
            secret_file = base / "tenant_b.txt"
            secret_file.write_text("secret", encoding="utf-8")
            (base / "link_in_base").symlink_to(secret_file)
            for fn in (fn_skill, fn_ref):
                with self.assertRaises(PermissionError):
                    fn(base, "nonexistent_dir/../link_in_base")  # type: ignore[operator]

        # 3. SSRF validator rejects empty userinfo and raw control/whitespace chars
        fake_httpx = types.ModuleType("httpx")
        sync_code = _extract_code_block(SSRF_REF, "def safe_fetch_json(")
        async_code = _extract_code_block(SSRF_REF, "async def async_safe_fetch_json(")
        ssrf_ns = _load_namespace(sync_code + "\n" + async_code, extra_modules={"httpx": fake_httpx})
        for bad_url in (
            "https://@api.example.com/v1",
            "https://:@api.example.com/v1",
            "https://api.example.com/\tpath",
            "https://api.example.com/path\r\n",
        ):
            with self.assertRaises(ValueError):
                ssrf_ns["validate_outbound_url"](bad_url, frozenset({"api.example.com"}))  # type: ignore[operator]
            with self.assertRaises(ValueError):
                asyncio.run(ssrf_ns["async_validate_outbound_url"](bad_url, frozenset({"api.example.com"})))  # type: ignore[operator]

        # 4. Starlette create_app fails closed on '*' or empty origins with allow_credentials=True
        fake_fa = types.ModuleType("fastapi")
        fake_fa_mw = types.ModuleType("fastapi.middleware")
        fake_fa_cors = types.ModuleType("fastapi.middleware.cors")
        fake_slow = types.ModuleType("slowapi")
        fake_slow_err = types.ModuleType("slowapi.errors")
        fake_slow_mw = types.ModuleType("slowapi.middleware")
        fake_slow_util = types.ModuleType("slowapi.util")

        class _StubApp:
            def __init__(self) -> None:
                self.state = types.SimpleNamespace()

            def add_exception_handler(self, *a, **kw) -> None:
                pass

            def add_middleware(self, *a, **kw) -> None:
                pass

            def post(self, *a, **kw):
                return lambda fn: fn

        class _StubLimiter:
            def __init__(self, **kw) -> None:
                pass

            def limit(self, *a, **kw):
                return lambda fn: fn

        fake_fa.FastAPI = _StubApp  # type: ignore[attr-defined]
        fake_fa.Request = object  # type: ignore[attr-defined]
        fake_fa_cors.CORSMiddleware = object  # type: ignore[attr-defined]
        fake_slow.Limiter = _StubLimiter  # type: ignore[attr-defined]
        fake_slow._rate_limit_exceeded_handler = lambda *a: None  # type: ignore[attr-defined]
        fake_slow_err.RateLimitExceeded = Exception  # type: ignore[attr-defined]
        fake_slow_mw.SlowAPIMiddleware = object  # type: ignore[attr-defined]
        fake_slow_util.get_remote_address = lambda r: "127.0.0.1"  # type: ignore[attr-defined]
        mw_code = _extract_code_block(SSRF_REF, "class SecurityHeadersMiddleware:")
        app_code = _extract_code_block(SSRF_REF, "def create_app(")
        app_ns = _load_namespace(
            mw_code + "\n" + app_code,
            extra_modules={
                "fastapi": fake_fa,
                "fastapi.middleware": fake_fa_mw,
                "fastapi.middleware.cors": fake_fa_cors,
                "slowapi": fake_slow,
                "slowapi.errors": fake_slow_err,
                "slowapi.middleware": fake_slow_mw,
                "slowapi.util": fake_slow_util,
            },
        )
        for bad_origins in ("*", "https://app.example.com, *", "", "ftp://bad.example.com"):
            with self.assertRaises(ValueError):
                app_ns["create_app"](redis_url="redis://localhost:6379/0", cors_allowed_origins=bad_origins)  # type: ignore[operator]
        self.assertIsNotNone(
            app_ns["create_app"](redis_url="redis://localhost:6379/0", cors_allowed_origins="https://app.example.com")  # type: ignore[operator]
        )

        # 5. Django NUM_PROXIES, verify-full, qty<=0; Nginx $remote_addr & non-writable app code; Pillow formats
        dj_prod = (REPO_ROOT / "skills/02-architecture/django-expert/references/production-settings-and-migrations.md").read_text(encoding="utf-8")
        self.assertIn('"NUM_PROXIES": 1', dj_prod)
        self.assertIn('"sslmode": "verify-full"', dj_prod)
        self.assertIn("if qty <= 0:", dj_prod)
        dep_doc = (REPO_ROOT / "skills/07-tooling-and-packaging/python-web-deployment/references/docker-servers-and-nginx.md").read_text(encoding="utf-8")
        self.assertIn("proxy_set_header X-Forwarded-For $remote_addr;", dep_doc)
        self.assertNotIn("--chown=appuser:appuser", dep_doc)
        self.assertNotIn("@sha256:00000000", dep_doc)
        self.assertIn("formats=allowed", fh_ref.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
