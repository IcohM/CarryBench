"""Shared data models for the stable testability workflow."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class TaskSpec:
    """One registered testability task and its ProgramBench runtime contract."""

    task_id: str
    instance_id: str
    task_dir: Path
    task_image: str
