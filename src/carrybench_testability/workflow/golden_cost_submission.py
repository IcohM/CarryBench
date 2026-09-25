"""Static admission checks for fixed-Python Stage2 test suites."""

from __future__ import annotations

import ast
import hashlib
import stat
import sys
from pathlib import Path
from typing import Any

from .golden_cost_protocol import FIXED_LAUNCHER


SUBMISSION_VALIDATION_SCHEMA = "pb-testability-python-suite-validation-v1"
_ALLOWED_ROOTS = frozenset(sys.stdlib_module_names)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_python_submission(submission: Path | str) -> dict[str, Any]:
    root = Path(submission).expanduser().resolve(strict=True)
    errors: list[dict[str, Any]] = []
    files: list[dict[str, Any]] = []
    python_files: list[Path] = []
    launcher = root / "run_stage2_tests.sh"
    expected = FIXED_LAUNCHER.encode("utf-8")
    if not launcher.is_file() or launcher.is_symlink():
        errors.append({"code": "launcher_missing_or_unsafe"})
    else:
        actual = launcher.read_bytes()
        if actual != expected:
            errors.append(
                {
                    "code": "launcher_not_fixed",
                    "expected_sha256": _sha256(expected),
                    "actual_sha256": _sha256(actual),
                }
            )

    for path in sorted(root.rglob("*")):
        info = path.lstat()
        relative = path.relative_to(root).as_posix()
        if stat.S_ISLNK(info.st_mode):
            errors.append({"code": "symlink_not_allowed", "path": relative})
            continue
        if stat.S_ISDIR(info.st_mode):
            continue
        if not stat.S_ISREG(info.st_mode):
            errors.append({"code": "special_file_not_allowed", "path": relative})
            continue
        if relative == "run_stage2_tests.sh":
            files.append({"path": relative, "bytes": info.st_size})
            continue
        if not relative.startswith("stage2_tests/") or path.suffix != ".py":
            errors.append({"code": "non_python_test_file", "path": relative})
            continue
        python_files.append(path)
        files.append({"path": relative, "bytes": info.st_size})

    observer = root / "stage2_tests" / "observer.py"
    if observer not in python_files:
        errors.append({"code": "observer_missing"})

    imports: set[str] = set()
    parseable = 0
    for path in python_files:
        relative = path.relative_to(root).as_posix()
        try:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=relative)
        except (OSError, UnicodeDecodeError, SyntaxError) as exc:
            errors.append(
                {
                    "code": "python_parse_error",
                    "path": relative,
                    "message": f"{type(exc).__name__}: {exc}",
                }
            )
            continue
        parseable += 1
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.update(alias.name.split(".", 1)[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                imports.add(node.module.split(".", 1)[0])

    local_modules = {
        path.stem
        for path in python_files
        if path.parent == root / "stage2_tests"
    }
    disallowed = sorted(imports - _ALLOWED_ROOTS - local_modules)
    if disallowed:
        errors.append(
            {
                "code": "non_stdlib_import",
                "modules": disallowed,
            }
        )

    return {
        "schema_version": SUBMISSION_VALIDATION_SCHEMA,
        "status": "accepted" if not errors else "rejected",
        "accepted": not errors,
        "language": "python",
        "dependency_policy": "standard_library_and_submitted_modules_only",
        "launcher_sha256": _sha256(expected),
        "python_file_count": len(python_files),
        "parseable_python_file_count": parseable,
        "imports": sorted(imports),
        "files": files,
        "errors": errors,
    }


__all__ = ["SUBMISSION_VALIDATION_SCHEMA", "validate_python_submission"]
