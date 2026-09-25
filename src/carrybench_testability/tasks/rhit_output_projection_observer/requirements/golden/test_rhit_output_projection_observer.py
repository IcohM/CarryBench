#!/usr/bin/env python3
"""LLM-free declarative golden observer for rhit_output_projection_observer."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

try:
    from declarative_observer import observe, write_result
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[5]))
    from carrybench_testability.tasks.declarative_observer import observe, write_result


SPEC = Path(__file__).resolve().parents[1] / "spec.json"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("executable", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = observe(
        args.executable.resolve(),
        json.loads(SPEC.read_text(encoding="utf-8")),
    )
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
    write_result(result, args.output)


if __name__ == "__main__":
    main()
