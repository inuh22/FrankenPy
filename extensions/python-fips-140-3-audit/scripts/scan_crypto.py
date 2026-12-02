#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["pyelftools>=0.31,<1", "macholib>=1.16,<2", "pefile>=2024.8.26,<2028"]
# ///
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) Christian Heimes (tiran_agent-skills)
# Licensed under the Apache License, Version 2.0 (see ../../../LICENSES/Apache-2.0.txt and ../../../NOTICE).
# Adapted from tiran_agent-skills/skills/crypto-fips-audit/scripts/scan_crypto.py;
# modelled on https://github.com/Quansight/torch-abi-audit (objectfile.py).
# FrankenPy modifications (Apache-2.0 §4(b)):
#   - Pinned PEP 723 dependency version ranges.
#   - Added regular-file check and 8-byte header magic inspection with `nfat_arch`
#     disambiguation so Java `.class` (`0xCAFEBABE`) files are not misclassified as Mach-O.
#   - Added AWS-LC, Windows CNG/CryptoAPI, and macOS CommonCrypto/Security symbol/lib
#     patterns and fixed OpenSSL `-fips` banner truncation (`[\w.\- ]+`).
#   - Replaced deprecated 32-bit `macholib.SymbolTable` usage with direct 32/64-bit
#     `LC_SYMTAB` (`nlist`/`nlist_64`) parsing and added lazy/upward Mach-O dylib commands.
#   - Hardened PE parsing with `errors="replace"` decoding and `DIRECTORY_ENTRY_DELAY_IMPORT`.
#   - Streamed `_scan_strings` in bounded chunks instead of full-file `read_bytes()` and
#     bounded banner regex lengths below `_SCAN_OVERLAP_BYTES` to prevent boundary drops.
#   - Bounded Mach-O `LC_SYMTAB` reads against file size/safety ceilings, capped per-symbol
#     string scan, switched `_macho_name` to `errors="replace"`, and used PE `fast_load=True`.
#   - Returned exit code 2 when optional binary-parser dependencies are missing and
#     updated reference path to `references/binary-inspection.md`.
"""Cross-format crypto evidence reader for compiled extensions.

Pure-Python parsing of ELF / Mach-O / PE via pyelftools / macholib / pefile,
dispatched by file magic. Unlike readelf/nm/otool/dumpbin (host-native), this runs
on any host and reads *any* arch/OS artifact -- so one Linux runner can inspect a
macOS ``.dylib`` or Windows ``.pyd`` from a wheel it never built.

For each file it reports the three binary-inspection signals in SKILL.md:

* linked libraries (ELF ``DT_NEEDED`` / PE imports / Mach-O load commands) --
  is a crypto provider a *system* dependency, or a bundled/hash-mangled copy?
* defined vs imported crypto symbols -- *defined* means crypto compiled straight
  in (static); *imported* means it calls an external copy it may not ship.
* version-banner strings -- an ``OpenSSL x.y.z`` banner with ``OPENSSLDIR:`` marks
  a real compiled-in copy; fork tells (BoringSSL / AWS-LC) disambiguate the API.

This gathers evidence; it does not decide FIPS compliance. See
``references/binary-inspection.md`` for how to read the output, and
``https://github.com/Quansight/torch-abi-audit`` (objectfile.py) for the fuller,
tested parser this is modelled on.

Usage:
  uv run scan_crypto.py path/to/_ext.so [more files ...]
  python3 scan_crypto.py path/to/_ext.pyd        # if deps already installed
"""

from __future__ import annotations

import argparse
import re
import struct
import sys
from pathlib import Path

# Crypto API symbols worth surfacing, across the validated system providers
# (OpenSSL/forks, NSS, GnuTLS, libgcrypt, nettle) plus common bundled libraries
# (ring, libsodium, BoringCrypto) and OS-native Windows/macOS crypto APIs.
CRYPTO_SYM = re.compile(
    r"EVP_|SSL_|OSSL_|RAND_|BN_|HMAC_|PKCS5_|X509_|EC_KEY_|RSA_"  # OpenSSL & forks
    r"|PK11_|NSS_|SECMOD_|SECKEY_|SECOID_"  # NSS
    r"|gnutls_|gcry_|nettle_"  # GnuTLS / libgcrypt / nettle
    r"|ring_|GFp_|aws_lc|awslc|AWSLC_|sodium_|nacl_|BORINGSSL|goboringcrypto"  # bundled
    r"|BCrypt[A-Z]\w*|NCrypt[A-Z]\w*"  # Windows CNG
    r"|Crypt(?:Acquire|Create|Decrypt|Encrypt|Gen|Hash|Import|Sign|Verify)\w*"  # Windows CryptoAPI
    r"|CCCrypt\w*|CCKeyDerivation\w*|CCHmac\w*|SecKey\w*"  # macOS CommonCrypto / Security
)
# Version banners / fork tells found in a raw string scan (bounded below _SCAN_OVERLAP_BYTES).
CRYPTO_STR = re.compile(
    rb"OpenSSL \d[\w.\- ]{1,128}|OPENSSLDIR|BoringSSL|AWS-LC(?: [\w.\-]{1,64})?|aws-lc-fips(?:-[\w.\-]{1,64})?"
    rb"|LibreSSL|libsodium|/ring-\d|/openssl-sys-\d|/aws-lc-"
    rb"|GnuTLS|libgcrypt|Libgcrypt|nettle|NSS ",  # GnuTLS / libgcrypt / nettle / NSS
)
# System crypto-provider sonames / DLL names / macOS Security framework.
CRYPTO_LIB = re.compile(
    r"crypto|ssl|sodium|nacl|gcrypt|gnutls|nettle|hogweed"  # OpenSSL/GnuTLS/gcrypt/nettle
    r"|nss|nspr|freebl|softokn|smime"  # NSS family
    r"|bcrypt|ncrypt|crypt32|security\.framework|commoncrypto",  # Windows CNG/CryptoAPI & macOS
    re.IGNORECASE,
)

_ELF_MAGIC = b"\x7fELF"
_PE_MAGIC = b"MZ"
# Mach-O thin (LE/BE, 32/64-bit) magics.
_MACHO_THIN_MAGICS = frozenset(
    {
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
    }
)
# Mach-O universal/fat magics (big-endian and byte-swapped, 32/64-bit).
# Note: 0xCAFEBABE is shared with Java .class files; disambiguate via nfat_arch.
_MACHO_FAT_BE_MAGICS = frozenset({b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"})
_MACHO_FAT_LE_MAGICS = frozenset({b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca"})
_MAX_NFAT_ARCH = 20
_SCAN_CHUNK_BYTES = 1024 * 1024
_SCAN_OVERLAP_BYTES = 512


def _is_macho_header(hdr: bytes) -> bool:
    """Return True if the 8-byte header identifies a thin or universal Mach-O binary."""
    magic = hdr[:4]
    if magic in _MACHO_THIN_MAGICS:
        return True
    if len(hdr) < 8:
        return False
    if magic in _MACHO_FAT_BE_MAGICS:
        nfat_arch = struct.unpack(">I", hdr[4:8])[0]
        return 1 <= nfat_arch <= _MAX_NFAT_ARCH
    if magic in _MACHO_FAT_LE_MAGICS:
        nfat_arch = struct.unpack("<I", hdr[4:8])[0]
        return 1 <= nfat_arch <= _MAX_NFAT_ARCH
    return False


class Report:
    """Evidence for one object file."""

    def __init__(self, path: Path, fmt: str) -> None:
        self.path = path
        self.fmt = fmt
        self.needed: set[str] = set()
        self.defined: set[str] = set()
        self.imported: set[str] = set()
        self.banners: set[str] = set()

    def crypto_defined(self) -> list[str]:
        return sorted(s for s in self.defined if CRYPTO_SYM.search(s))

    def crypto_imported(self) -> list[str]:
        return sorted(s for s in self.imported if CRYPTO_SYM.search(s))

    def crypto_needed(self) -> list[str]:
        return sorted(n for n in self.needed if CRYPTO_LIB.search(n))


def read(path: Path) -> Report:
    if not path.is_file():
        raise FileNotFoundError(f"not a regular file: {path}")
    with path.open("rb") as fh:
        hdr = fh.read(8)
    magic = hdr[:4]
    if magic == _ELF_MAGIC:
        rep = _read_elf(path)
    elif _is_macho_header(hdr):
        rep = _read_macho(path)
    elif magic[:2] == _PE_MAGIC:
        rep = _read_pe(path)
    else:
        raise ValueError(f"unrecognised object file format: {path}")
    _scan_strings(path, rep)
    return rep


def _read_elf(path: Path) -> Report:
    from elftools.elf.dynamic import DynamicSection
    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection

    rep = Report(path, "ELF")
    with path.open("rb") as fh:
        elf = ELFFile(fh)
        dyn = elf.get_section_by_name(".dynamic")
        if isinstance(dyn, DynamicSection):
            for tag in dyn.iter_tags("DT_NEEDED"):
                rep.needed.add(tag.needed)
        # .dynsym is authoritative for dynamic linkage; .symtab (unstripped) can
        # additionally surface a static copy hidden from .dynsym by a version script.
        for name in (".dynsym", ".symtab"):
            sec = elf.get_section_by_name(name)
            if isinstance(sec, SymbolTableSection):
                for sym in sec.iter_symbols():
                    if not sym.name:
                        continue
                    if sym["st_shndx"] == "SHN_UNDEF":
                        rep.imported.add(sym.name)
                    else:
                        rep.defined.add(sym.name)
    return rep


def _read_macho(path: Path) -> Report:
    from macholib import mach_o
    from macholib.MachO import MachO

    rep = Report(path, "Mach-O")
    # Include standard, weak, reexport, lazy-load (0x20), and upward (0x80000023) dylib loads.
    dep_cmds = {0x20, 0x80000023}
    for attr in (
        "LC_LOAD_DYLIB",
        "LC_LOAD_WEAK_DYLIB",
        "LC_REEXPORT_DYLIB",
        "LC_LAZY_LOAD_DYLIB",
        "LC_LOAD_LAZY_DYLIB",
        "LC_LOAD_UPWARD_DYLIB",
    ):
        if (cmd_id := getattr(mach_o, attr, None)) is not None:
            dep_cmds.add(cmd_id)
    lc_symtab = getattr(mach_o, "LC_SYMTAB", 0x2)
    magic_64 = {
        getattr(mach_o, "MH_MAGIC_64", 0xFEEDFACF),
        getattr(mach_o, "MH_CIGAM_64", 0xCFFAEDFE),
    }

    macho = MachO(str(path))
    with path.open("rb") as fh:
        for header in macho.headers:  # fat binary: one header per arch
            symtab_cmd = None
            for load_cmd, cmd, data in header.commands:
                if load_cmd.cmd in dep_cmds and isinstance(data, bytes):
                    rep.needed.add(data.rstrip(b"\x00").decode("utf-8", "replace"))
                elif load_cmd.cmd == lc_symtab:
                    symtab_cmd = cmd
            if symtab_cmd is None or symtab_cmd.nsyms == 0:
                continue
            hdr_magic = getattr(header, "MH_MAGIC", None)
            if hdr_magic is None and hasattr(header, "header"):
                hdr_magic = getattr(header.header, "magic", 0)
            is_64 = hdr_magic in magic_64
            endian = getattr(header, "endian", "<")
            entry_struct = struct.Struct(f"{endian}IBBH{'Q' if is_64 else 'I'}")
            base = getattr(header, "offset", 0)
            file_size = path.stat().st_size
            str_off = base + symtab_cmd.stroff
            sym_off = base + symtab_cmd.symoff
            if str_off < 0 or sym_off < 0 or str_off >= file_size or sym_off >= file_size:
                continue
            str_len = min(symtab_cmd.strsize, file_size - str_off, _MAX_MACHO_STRTAB_BYTES)
            max_syms = min(symtab_cmd.nsyms, _MAX_MACHO_SYMS, (file_size - sym_off) // entry_struct.size)
            if str_len <= 0 or max_syms <= 0:
                continue
            fh.seek(str_off)
            strtab = fh.read(str_len)
            fh.seek(sym_off)
            raw_syms = fh.read(max_syms * entry_struct.size)
            usable = len(raw_syms) - (len(raw_syms) % entry_struct.size)
            for n_strx, n_type, _n_sect, _n_desc, _n_value in entry_struct.iter_unpack(raw_syms[:usable]):
                if n_type & 0xE0:  # N_STAB debug symbol
                    continue
                if n_strx >= len(strtab):
                    continue
                end = strtab.find(b"\x00", n_strx, n_strx + _MAX_SYMBOL_NAME_BYTES)
                raw = strtab[n_strx : n_strx + _MAX_SYMBOL_NAME_BYTES] if end == -1 else strtab[n_strx:end]
                if name := _macho_name(raw):
                    if (n_type & 0x0E) == 0:  # N_UNDF
                        rep.imported.add(name)
                    else:
                        rep.defined.add(name)
    return rep


_MAX_MACHO_STRTAB_BYTES = 64 * 1024 * 1024  # 64 MiB ceiling on untrusted Mach-O strtab
_MAX_MACHO_SYMS = 1_000_000
_MAX_SYMBOL_NAME_BYTES = 4096


def _macho_name(raw: bytes | str) -> str:
    name = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
    return name.removeprefix("_")  # drop the external-symbol underscore


def _read_pe(path: Path) -> Report:
    import pefile

    rep = Report(path, "PE")
    try:
        pe = pefile.PE(str(path), fast_load=True)
    except TypeError:
        pe = pefile.PE(str(path))
    try:
        dir_entries = getattr(pefile, "DIRECTORY_ENTRY", None)
        if isinstance(dir_entries, dict):
            wanted = [
                dir_entries[k]
                for k in (
                    "IMAGE_DIRECTORY_ENTRY_IMPORT",
                    "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT",
                    "IMAGE_DIRECTORY_ENTRY_EXPORT",
                )
                if k in dir_entries
            ]
            pe.parse_data_directories(directories=wanted)
        else:
            pe.parse_data_directories()
        for dir_attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
            for entry in getattr(pe, dir_attr, ()):
                if entry.dll:
                    rep.needed.add(entry.dll.decode("utf-8", "replace"))
                for imp in entry.imports:
                    if imp.name:
                        rep.imported.add(imp.name.decode("utf-8", "replace"))
        export_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        if export_dir is not None:
            for exp in export_dir.symbols:
                if exp.name:
                    rep.defined.add(exp.name.decode("utf-8", "replace"))
    finally:
        pe.close()
    return rep


def _scan_strings(path: Path, rep: Report) -> None:
    """A streaming strings(1)-style banner scan -- catches a static copy with no imports."""
    tail = b""
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(_SCAN_CHUNK_BYTES)
            if not chunk:
                for match in CRYPTO_STR.finditer(tail):
                    rep.banners.add(match.group().decode("utf-8", "replace"))
                break
            buf = tail + chunk
            safe_cutoff = len(buf) - _SCAN_OVERLAP_BYTES
            for match in CRYPTO_STR.finditer(buf):
                if match.end() < len(buf) and match.start() < safe_cutoff:
                    rep.banners.add(match.group().decode("utf-8", "replace"))
            tail = buf[-_SCAN_OVERLAP_BYTES:] if len(buf) > _SCAN_OVERLAP_BYTES else buf


def _fmt(items: list[str], verbose: bool, cap: int = 12) -> str:
    if not items:
        return "(none)"
    if verbose or len(items) <= cap:
        return ", ".join(items)
    return f"{', '.join(items[:cap])}  (+{len(items) - cap} more; -v for all)"


def _print(rep: Report, verbose: bool) -> None:
    defined, imported = rep.crypto_defined(), rep.crypto_imported()
    print(f"\n{rep.path}  [{rep.fmt}]")
    print(f"  crypto libs linked : {_fmt(rep.crypto_needed(), verbose)}")
    print(f"  defined (static)   : [{len(defined)}] {_fmt(defined, verbose)}")
    print(f"  imported (external): [{len(imported)}] {_fmt(imported, verbose)}")
    print(f"  banners/strings    : {_fmt(sorted(rep.banners), verbose)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("files", nargs="+", type=Path, help="object file(s) to scan")
    parser.add_argument(
        "-v", "--verbose", action="store_true", help="print every symbol, uncapped"
    )
    args = parser.parse_args(argv)

    exit_code = 0
    for path in args.files:
        try:
            _print(read(path), args.verbose)
        except ModuleNotFoundError as exc:
            print(
                f"\n{path}: ERROR: missing optional dependency ({exc}); "
                "run via `uv run scan_crypto.py` or install pyelftools/macholib/pefile",
                file=sys.stderr,
            )
            exit_code = 2
        except Exception as exc:  # noqa: BLE001 -- keep going across a file set
            print(f"\n{path}: ERROR: {exc}", file=sys.stderr)
            if exit_code == 0:
                exit_code = 1
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
