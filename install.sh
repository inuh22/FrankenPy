#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Juni (inuh22)
# Thin POSIX wrapper for FrankenPy's cross-platform pure-stdlib install.py.
# Usage (local checkout):    ./install.sh --agent claude --scope user
# Usage (Netdata-style):
#   curl -fsSL https://raw.githubusercontent.com/inuh22/FrankenPy/main/install.sh -o /tmp/frankenpy-install.sh
#   sh /tmp/frankenpy-install.sh --dry-run

set -eu

FRANKENPY_RAW_BASE="${FRANKENPY_RAW_BASE:-https://raw.githubusercontent.com/inuh22/FrankenPy}"
REF="${FRANKENPY_REF:-main}"
TMP_INSTALLER=""

cleanup() {
    if [ -n "${TMP_INSTALLER:-}" ] && [ -f "$TMP_INSTALLER" ]; then
        rm -f -- "$TMP_INSTALLER"
    fi
}

find_python() {
    for candidate in python3 python; do
        if command -v "$candidate" >/dev/null 2>&1; then
            if "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
                printf '%s\n' "$candidate"
                return 0
            fi
        fi
    done
    return 1
}

validate_ref() {
    ref_val="$1"
    if [ -z "$ref_val" ]; then
        return 1
    fi
    case "$ref_val" in
        -*|/*|*/|*.lock|*..*|*//*|*[!A-Za-z0-9._/-]*)
            return 1
            ;;
    esac
    return 0
}

parse_ref_override() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --ref)
                if [ "$#" -ge 2 ]; then
                    REF="$2"
                    shift 2
                    continue
                fi
                ;;
            --ref=*)
                REF="${1#--ref=}"
                ;;
        esac
        shift
    done
}

PYTHON_BIN="$(find_python || true)"
if [ -z "$PYTHON_BIN" ]; then
    printf 'error: Python 3.11+ is required to run the FrankenPy installer.\n' >&2
    exit 2
fi

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
if [ -f "$SCRIPT_DIR/install.py" ]; then
    exec "$PYTHON_BIN" -B -- "$SCRIPT_DIR/install.py" "$@"
fi

# Standalone Netdata-style invocation: fetch matching install.py into a temporary file.
case "$FRANKENPY_RAW_BASE" in
    https://*) ;;
    *)
        printf 'error: FRANKENPY_RAW_BASE must start with https://\n' >&2
        exit 2
        ;;
esac

parse_ref_override "$@"
if ! validate_ref "$REF"; then
    printf 'error: Invalid --ref value: %s\n' "$REF" >&2
    exit 2
fi

trap cleanup EXIT HUP INT TERM
TMP_INSTALLER="$(mktemp "${TMPDIR:-/tmp}/frankenpy-install.XXXXXX")"
INSTALL_URL="${FRANKENPY_RAW_BASE}/${REF}/install.py"

if command -v curl >/dev/null 2>&1; then
    curl -fsSL -- "$INSTALL_URL" -o "$TMP_INSTALLER"
elif command -v wget >/dev/null 2>&1; then
    wget -qO "$TMP_INSTALLER" -- "$INSTALL_URL"
else
    printf 'error: curl or wget is required when running install.sh outside a local FrankenPy checkout.\n' >&2
    exit 2
fi

if [ ! -s "$TMP_INSTALLER" ]; then
    printf 'error: Downloaded installer from %s is empty.\n' "$INSTALL_URL" >&2
    exit 2
fi

"$PYTHON_BIN" -B -- "$TMP_INSTALLER" "$@"
