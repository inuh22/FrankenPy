# Shipping PEP 561 `py.typed`, Stub Generation, and Verification

> **Applicability:** Publishable Python libraries only — deployed web apps (`[tool.uv] package = false`) do not need `py.typed` or `check_py_typed.py`.

## 1. PEP 561 `py.typed` Marker

Without `src/<pkg>/py.typed`, PEP 561 type checkers treat your entire installed package as `Any`, silently disabling consumer type checking.

- Create an empty file `src/<pkg>/py.typed`.
- Verify it is included in **both** the built wheel and sdist using [`../scripts/check_py_typed.py`](../scripts/check_py_typed.py):
  ```bash
  uv build
  python3 scripts/check_py_typed.py --root .
  ```
- `uv_build`, `hatchling`, and `flit` include `py.typed` automatically under `src/<pkg>/`. For `setuptools`, verify `[tool.setuptools.package-data]` includes `py.typed` and `*.pyi`.

## 2. Stub Generation for Compiled Extensions

Pure-Python libraries should use inline annotations. Compiled extensions (`C`, `C++`, `Rust`, `Cython`) should ship `.pyi` stub files beside the compiled `.so`/`.pyd`:

- **`nanobind`:** `nanobind.stubgen` integrated into scikit-build-core / CMake build.
- **`pybind11`:** `pybind11-stubgen` run against built extension in CI.
- **`PyO3` (Rust):** `pyo3-stub-gen` or maintained `.pyi` files verified by `stubtest`.
- **`Cython`:** Keep `.pxd`/annotations clean and validate generated stubs against runtime signatures.

## 3. Verifying Published Library Types (Multi-Checker)

While an application gates on one checker, a published typed library has consumers on both `mypy` and `pyright`:

```bash
# Check stub accuracy against actual runtime objects
uv run stubtest my_package

# Check public API type completeness (0 unknown/partially-unknown exports)
uv run pyright --verifytypes my_package --ignoreexternal
```

Treat `stubtest` drift (signature or attribute mismatches between `.pyi` and runtime) as a release blocker.
