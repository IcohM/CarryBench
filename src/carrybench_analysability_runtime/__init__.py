"""Reusable analysability workflow helpers."""

from importlib import import_module

from .exam import build_exam_pack_from_results, compare_answers
from .question_labels import build_question_labels
from .question_bank import prepare_exam_from_question_bank

__all__ = [
    "AnalysabilityLitellmModel",
    "AnalysabilityLitellmResponseModel",
    "build_exam_pack_from_results",
    "build_exam_prompt",
    "build_question_labels",
    "compare_answers",
    "grade_contract_answers",
    "prepare_exam_from_question_bank",
    "preflight_contract",
    "run_exam",
]


def __getattr__(name: str):
    if name in {"build_exam_prompt", "run_exam"}:
        runner = import_module(".runner", __name__)
        return getattr(runner, name)
    if name in {"grade_contract_answers", "preflight_contract"}:
        pytest_contract = import_module(".pytest_contract", __name__)
        return getattr(pytest_contract, name)
    if name in {"AnalysabilityLitellmModel", "AnalysabilityLitellmResponseModel"}:
        readonly_model = import_module(".readonly_model", __name__)
        return getattr(readonly_model, name)
    raise AttributeError(name)
