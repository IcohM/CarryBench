#!/usr/bin/env python3
"""LLM-free declarative golden observer."""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path
try:
    from declarative_observer import observe, write_result
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
    from declarative_observer import observe, write_result

SPEC = Path(__file__).resolve().parents[1] / "spec.json"

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("executable", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    write_result(observe(args.executable, json.loads(SPEC.read_text(encoding="utf-8"))), args.output)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
