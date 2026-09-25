from __future__ import annotations

import hashlib
import re


def stable_test_id(*, task_id: str, branch: str, canonical_test: str) -> str:
    return f"{task_id}::{branch}::{canonical_test}"


def safe_output_name(identifier: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", identifier).strip("._")
    digest = hashlib.sha256(identifier.encode("utf-8")).hexdigest()[:12]
    if not stem:
        stem = "item"
    return f"{stem[:80]}_{digest}"
