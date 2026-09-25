from __future__ import annotations

import csv
import json
import math
import random
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .exam import (
    common_pass_by_branch,
    enriched_materialized_records,
    load_active_tests,
    load_jsonl,
    load_resolved_job_metadata,
    reference_from_test_group,
    stage2_question_from_group,
    write_jsonl,
    write_question_index,
)
from .pytest_contract import preflight_contract


BANK_SCHEMA_VERSION = "source-test-bank-v1"
HELP_VERSION_TOKENS = {"-h", "--help", "help", "-version", "--version", "version", "--argc-help", "--argc-version"}
NUMBER_ARG_RE = re.compile(r"^-?\d+(\.\d+)?$")


def _has_hidden_path_dependency(record: dict[str, Any]) -> bool:
    classification = record.get("classification_v2", {})
    input_dependency = classification.get("input_dependency", {})
    return bool(input_dependency.get("requires_hidden_path_content"))


def _question_distributions(questions: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    invocation_counts = Counter(str(question.get("invocation_count", 0)) for question in questions)
    question_types: Counter[str] = Counter()
    answer_shapes: Counter[str] = Counter()
    branches: Counter[str] = Counter()
    for question in questions:
        branches[str(question.get("branch", ""))] += 1
        invocation_types: set[str] = set()
        invocation_shapes: set[str] = set()
        for invocation in question.get("invocations", []):
            if not isinstance(invocation, dict):
                continue
            invocation_types.add(_invocation_question_type(invocation))
            shape = _invocation_answer_shape(invocation)
            if shape:
                invocation_shapes.add(str(shape))
        question_types["+".join(sorted(invocation_types)) or "unknown"] += 1
        answer_shapes["+".join(sorted(invocation_shapes)) or "unknown"] += 1
    return {
        "invocation_count": dict(sorted(invocation_counts.items())),
        "question_type": dict(sorted(question_types.items())),
        "answer_shape": dict(sorted(answer_shapes.items())),
        "branch": dict(sorted(branches.items())),
    }


def _question_stratum_value(question: dict[str, Any], field: str) -> str:
    if field == "branch":
        return str(question.get("branch", ""))
    if field == "invocation_count":
        return str(question.get("invocation_count", 0))
    if field == "question_type":
        values = {
            _invocation_question_type(invocation)
            for invocation in question.get("invocations", [])
            if isinstance(invocation, dict)
        }
        return "+".join(sorted(values)) or "unknown"
    if field == "answer_shape":
        values = {
            _invocation_answer_shape(invocation)
            for invocation in question.get("invocations", [])
            if isinstance(invocation, dict)
        }
        return "+".join(sorted(values)) or "unknown"
    raise ValueError(f"Unsupported stratification field: {field}")


def _question_stratum_key(question: dict[str, Any], fields: list[str]) -> tuple[str, ...]:
    return tuple(_question_stratum_value(question, field) for field in fields)


def _invocation_question_type(invocation: dict[str, Any]) -> str:
    direct = str(invocation.get("question_type") or "")
    if direct:
        return direct
    return str(
        invocation.get("classification_v2", {})
        .get("usability", {})
        .get("question_type")
        or invocation.get("classification_v2", {})
        .get("usability", {})
        .get("legacy_question_type")
        or "unknown"
    )


def _invocation_answer_shape(invocation: dict[str, Any]) -> str:
    return str(
        invocation.get("classification_v2", {})
        .get("io_shape", {})
        .get("answer_shape")
        or "unknown"
    )


def _looks_like_path_arg(value: str) -> bool:
    if not value or value.startswith("-") or "://" in value:
        return False
    return value.startswith("/") or value.startswith("./") or value.startswith("../") or "/" in value


def _normalized_argv_token(value: Any) -> str:
    text = str(value)
    if _looks_like_path_arg(text):
        return "<PATH>"
    if NUMBER_ARG_RE.match(text):
        return "<NUM>"
    if len(text) > 80:
        return "<LONG_ARG>"
    return text


def _normalized_argv_signature(invocation: dict[str, Any]) -> str:
    argv = invocation.get("input", {}).get("argv", [])
    if not isinstance(argv, list) or not argv:
        return "<NO_ARGS>"
    return " ".join(_normalized_argv_token(value) for value in argv)


def _snapshot_file_stats(question: dict[str, Any]) -> tuple[int, int]:
    file_count = 0
    byte_count = 0
    for invocation in question.get("invocations", []):
        if not isinstance(invocation, dict):
            continue
        for snapshot in invocation.get("input", {}).get("files_before", {}).values():
            if not isinstance(snapshot, dict):
                continue
            entries = snapshot.get("entries", {})
            if isinstance(entries, dict):
                file_count += len(entries)
                for entry in entries.values():
                    if isinstance(entry, dict):
                        byte_count += int(entry.get("size") or 0)
    return file_count, byte_count


def _bucket_number(value: int, thresholds: list[tuple[int, str]], default: str) -> str:
    for threshold, label in thresholds:
        if value <= threshold:
            return label
    return default


def _question_feature(question: dict[str, Any]) -> dict[str, Any]:
    invocations = [invocation for invocation in question.get("invocations", []) if isinstance(invocation, dict)]
    question_types = {_invocation_question_type(invocation) for invocation in invocations}
    answer_shapes = {_invocation_answer_shape(invocation) for invocation in invocations}
    semantic_behaviors: set[str] = set()
    file_fixtures: set[str] = set()
    output_len = 0
    argv_signatures: list[str] = []
    for invocation in invocations:
        classification = invocation.get("classification_v2", {})
        io_shape = classification.get("io_shape", {})
        output_len += int(io_shape.get("stdout_len") or 0)
        output_len += int(io_shape.get("stderr_len") or 0)
        for behavior in classification.get("semantic_behavior", []) or []:
            semantic_behaviors.add(str(behavior))
        fixture = classification.get("input_dependency", {}).get("file_fixture")
        file_fixtures.add(str(fixture or "unknown"))
        argv_signatures.append(_normalized_argv_signature(invocation))

    main_type = _main_question_type(question_types)
    answer_shape = "+".join(sorted(answer_shapes)) or "unknown"
    file_fixture = "+".join(sorted(file_fixtures)) or "unknown"
    argv_signature = " || ".join(argv_signatures) or "<NO_INVOCATIONS>"
    argv_tokens = set(argv_signature.replace("||", " ").split())
    help_like_argv = bool(argv_tokens & HELP_VERSION_TOKENS)
    simple_argv_signature = _simple_argv_signature(argv_signature)
    file_count, file_bytes = _snapshot_file_stats(question)
    invocation_count = int(question.get("invocation_count") or len(invocations))
    difficulty = _difficulty_bucket(
        main_type=main_type,
        answer_shape=answer_shape,
        output_len=output_len,
        file_fixture=file_fixture,
        file_count=file_count,
        invocation_count=invocation_count,
    )
    return {
        "answer_shape": answer_shape,
        "argv_signature": argv_signature,
        "branch": str(question.get("branch", "")),
        "difficulty": difficulty,
        "file_bytes": file_bytes,
        "file_count": file_count,
        "file_count_bucket": _bucket_number(file_count, [(0, "0"), (1, "1"), (5, "2-5"), (20, "6-20")], ">20"),
        "file_fixture": file_fixture,
        "help_like_argv": help_like_argv,
        "invocation_count": invocation_count,
        "main_type": main_type,
        "output_len": output_len,
        "output_len_bucket": _bucket_number(output_len, [(0, "0"), (200, "<=200"), (1000, "<=1000"), (3000, "<=3000")], ">3000"),
        "question_type": "+".join(sorted(question_types)) or "unknown",
        "semantic_behavior": "+".join(sorted(semantic_behaviors)) or "unknown",
        "simple_argv_signature": simple_argv_signature,
        "task_id": str(question.get("task_id", "")),
    }


def _simple_argv_signature(argv_signature: str) -> bool:
    if argv_signature in {"<NO_ARGS>", "<NO_INVOCATIONS>", "<PATH>", ".", "-"}:
        return True
    if "||" in argv_signature:
        return False
    parts = argv_signature.split()
    if len(parts) > 2:
        return False
    return "<PATH>" not in parts and "<LONG_ARG>" not in parts


def _argv_signature_cap(feature: dict[str, Any], config: dict[str, Any]) -> int:
    if feature.get("help_like_argv"):
        return int(config.get("max_help_like_argv_signature", 2))
    if feature.get("simple_argv_signature"):
        return int(config.get("max_simple_argv_signature", 2))
    return int(config.get("max_same_argv_signature", 5))


def _main_question_type(question_types: set[str]) -> str:
    if "fixture_to_output" in question_types:
        return "fixture_to_output"
    if "argument_behavior" in question_types:
        return "argument_behavior"
    if "diagnostic_or_error" in question_types:
        return "diagnostic_or_error"
    if "help_or_version" in question_types:
        return "help_or_version"
    if "empty_success" in question_types:
        return "empty_success"
    return "+".join(sorted(question_types)) or "unknown"


def _difficulty_bucket(
    *,
    main_type: str,
    answer_shape: str,
    output_len: int,
    file_fixture: str,
    file_count: int,
    invocation_count: int,
) -> str:
    score = 0.0
    if main_type in {"fixture_to_output", "argument_behavior"}:
        score += 2.0
    if main_type == "diagnostic_or_error":
        score += 1.0
    if main_type in {"help_or_version", "empty_success"}:
        score -= 2.0
    if "json" in answer_shape or "tree" in answer_shape or "table" in answer_shape:
        score += 1.0
    if "mixed_" in answer_shape:
        score += 1.0
    if file_fixture not in {"none", "unknown"}:
        score += 1.0
    if file_count > 1:
        score += 0.5
    if output_len == 0:
        score -= 1.0
    elif output_len <= 1000:
        score += 0.5
    elif output_len > 3000:
        score -= 1.0
    if invocation_count > 1:
        score += 0.5
    if invocation_count > 3:
        score -= 1.0
    if score <= 0:
        return "easy"
    structural_hard = output_len > 3000 or file_count > 20 or invocation_count > 2
    if (structural_hard and score >= 4) or score >= 5.5:
        return "hard"
    return "medium"


def _feature_distributions(features: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    distributions: dict[str, dict[str, int]] = {}
    for field in [
        "main_type",
        "question_type",
        "answer_shape",
        "difficulty",
        "output_len_bucket",
        "file_fixture",
        "file_count_bucket",
        "help_like_argv",
        "simple_argv_signature",
        "task_id",
        "branch",
        "invocation_count",
    ]:
        counter = Counter(str(feature.get(field, "")) for feature in features)
        distributions[field] = dict(sorted(counter.items()))
    argv_counter = Counter(str(feature.get("argv_signature", "")) for feature in features)
    distributions["argv_signature_top"] = dict(argv_counter.most_common(20))
    return distributions


def _selected_feature_rows(
    selected: list[dict[str, Any]],
    features_by_id: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    rows = []
    for index, question in enumerate(selected):
        test_id = str(question.get("test_id", ""))
        feature = features_by_id.get(test_id, {})
        rows.append(
            {
                "index": index,
                "test_id": test_id,
                "task_id": question.get("task_id", ""),
                "source_test": question.get("source_test", ""),
                "branch": question.get("branch", ""),
                "main_type": feature.get("main_type", ""),
                "answer_shape": feature.get("answer_shape", ""),
                "difficulty": feature.get("difficulty", ""),
                "argv_signature": feature.get("argv_signature", ""),
                "output_len": feature.get("output_len", 0),
                "file_fixture": feature.get("file_fixture", ""),
                "invocation_count": feature.get("invocation_count", 0),
            }
        )
    return rows


def _select_balanced_diverse_questions(
    questions: list[dict[str, Any]],
    *,
    sample_size: int | None,
    sample_seed: int,
    sampling_config: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if sample_size is None:
        return questions, {"method": "none"}
    if sample_size <= 0:
        raise ValueError("sample_size must be positive when provided.")
    config = sampling_config or {}
    target_size = min(sample_size, len(questions))
    features_by_id = {str(question.get("test_id", "")): _question_feature(question) for question in questions}
    source_features = [features_by_id[str(question.get("test_id", ""))] for question in questions]
    if target_size >= len(questions):
        return questions, {
            "method": "balanced_diverse",
            "sample_size": sample_size,
            "sample_seed": sample_seed,
            "source_question_count": len(questions),
            "selected_question_count": len(questions),
            "requested_question_count": sample_size,
            "target_question_count": target_size,
            "underfilled_by_caps": False,
            "underfilled_by_source": sample_size > len(questions),
            "emergency_simple_fill_count": 0,
            "relaxation_level_used": None,
            "note": "sample_size >= source_question_count; selected all questions",
            "source_feature_distributions": _feature_distributions(source_features),
            "selected_feature_distributions": _feature_distributions(source_features),
            "selected_features": _selected_feature_rows(questions, features_by_id),
        }

    rng = random.Random(sample_seed)
    jitter = {str(question.get("test_id", "")): rng.random() for question in questions}
    max_same_argv = int(config.get("max_same_argv_signature", 2))
    max_help_version = int(config.get("max_help_version", max(1, min(4, math.ceil(target_size * 0.08)))))
    max_empty_success = int(config.get("max_empty_success", max(1, min(3, math.ceil(target_size * 0.06)))))
    max_help_like_argv = int(config.get("max_help_like_argv", max_help_version))
    max_long_output = int(config.get("max_long_output", max(1, math.ceil(target_size * 0.06))))
    max_multi_invocation = int(config.get("max_multi_invocation", max(4, math.ceil(target_size * 0.2))))
    max_simple_argv_signature = int(config.get("max_simple_argv_signature", 2))
    max_branch_fraction = float(config.get("max_branch_fraction", 0.35))
    max_branch_count = max(1, math.ceil(target_size * max_branch_fraction))
    task_ids = {str(feature.get("task_id", "")) for feature in source_features if feature.get("task_id")}
    source_task_counts = Counter(str(feature.get("task_id", "")) for feature in source_features if feature.get("task_id"))
    max_task_fraction = float(config.get("max_task_fraction", 0.20))
    max_task_count = max(1, math.ceil(target_size * max_task_fraction)) if len(task_ids) > 1 else target_size
    target_per_task = max(1, math.ceil(target_size / max(1, len(task_ids))))
    requested_min_task_count = int(config.get("min_task_count", config.get("min_case_questions", 0)))
    effective_min_task_count = 0
    min_task_targets: dict[str, int] = {}
    if len(task_ids) > 1 and requested_min_task_count > 0:
        effective_min_task_count = min(requested_min_task_count, target_size // max(1, len(task_ids)))
        min_task_targets = {
            task_id: min(effective_min_task_count, source_task_counts[task_id])
            for task_id in sorted(task_ids)
        }
    target_ratios = {
        "fixture_to_output": 0.35,
        "argument_behavior": 0.20,
        "diagnostic_or_error": 0.22,
        "help_or_version": 0.06,
        "empty_success": 0.04,
    }
    target_ratios.update({str(key): float(value) for key, value in config.get("target_type_ratios", {}).items()})
    type_targets = {
        key: max(1, round(target_size * value))
        for key, value in target_ratios.items()
        if value > 0
    }
    difficulty_targets = {
        "easy": max(1, round(target_size * 0.15)),
        "medium": max(1, round(target_size * 0.70)),
        "hard": max(1, round(target_size * 0.15)),
    }
    selected: list[dict[str, Any]] = []
    selected_ids: set[str] = set()
    counts: dict[str, Counter[str]] = {
        "argv_signature": Counter(),
        "answer_shape": Counter(),
        "branch": Counter(),
        "difficulty": Counter(),
        "main_type": Counter(),
        "task_id": Counter(),
    }
    special_counts = Counter()
    relaxation_used = 0
    emergency_simple_fill_count = 0

    def add(question: dict[str, Any]) -> None:
        test_id = str(question.get("test_id", ""))
        feature = features_by_id[test_id]
        selected.append(question)
        selected_ids.add(test_id)
        for field in counts:
            counts[field][str(feature.get(field, ""))] += 1
        if feature["main_type"] == "help_or_version":
            special_counts["help_or_version"] += 1
        if feature.get("help_like_argv"):
            special_counts["help_like_argv"] += 1
        if feature["main_type"] == "empty_success":
            special_counts["empty_success"] += 1
        if int(feature["output_len"]) > 3000:
            special_counts["long_output"] += 1
        if int(feature["invocation_count"]) > 1:
            special_counts["multi_invocation"] += 1

    def can_add(question: dict[str, Any], relaxation: int) -> bool:
        test_id = str(question.get("test_id", ""))
        if test_id in selected_ids:
            return False
        feature = features_by_id[test_id]
        emergency_simple_fill = relaxation >= 5
        argv_cap = _argv_signature_cap(feature, config)
        argv_signature = str(feature["argv_signature"])
        simple_or_help_signature = bool(feature.get("help_like_argv")) or _simple_argv_signature(argv_signature)
        if counts["argv_signature"][argv_signature] >= argv_cap:
            if simple_or_help_signature:
                if not emergency_simple_fill:
                    return False
            elif relaxation < 3:
                return False
        if relaxation < 2 and counts["branch"][feature["branch"]] >= max_branch_count:
            return False
        if relaxation < 2 and len(task_ids) > 1 and counts["task_id"][str(feature.get("task_id", ""))] >= max_task_count:
            return False
        if (
            not emergency_simple_fill
            and feature["main_type"] == "help_or_version"
            and special_counts["help_or_version"] >= max_help_version
        ):
            return False
        if (
            not emergency_simple_fill
            and feature.get("help_like_argv")
            and special_counts["help_like_argv"] >= max_help_like_argv
        ):
            return False
        if (
            not emergency_simple_fill
            and feature["main_type"] == "empty_success"
            and special_counts["empty_success"] >= max_empty_success
        ):
            return False
        if int(feature["output_len"]) > 3000 and special_counts["long_output"] >= max_long_output:
            return False
        if relaxation < 1 and int(feature["invocation_count"]) > 1 and special_counts["multi_invocation"] >= max_multi_invocation:
            return False
        return True

    def score(question: dict[str, Any]) -> float:
        test_id = str(question.get("test_id", ""))
        feature = features_by_id[test_id]
        main_type = str(feature["main_type"])
        difficulty = str(feature["difficulty"])
        value = jitter[test_id] * 0.01
        target = type_targets.get(main_type)
        if target:
            value += 5.0 * max(target - counts["main_type"][main_type], 0) / target
            if counts["main_type"][main_type] >= target:
                value -= 4.0 * (counts["main_type"][main_type] - target + 1) / target
        difficulty_target = difficulty_targets.get(difficulty, 1)
        value += 2.0 * max(difficulty_target - counts["difficulty"][difficulty], 0) / difficulty_target
        if difficulty == "medium":
            value += 1.5
        elif difficulty == "easy":
            value -= 0.75
        elif difficulty == "hard":
            value -= 0.25
        answer_shape = str(feature["answer_shape"])
        if counts["answer_shape"][answer_shape] == 0:
            value += 2.5
        else:
            value += 0.5 / (1 + counts["answer_shape"][answer_shape])
        branch = str(feature["branch"])
        value += 1.0 / (1 + counts["branch"][branch])
        task_id = str(feature.get("task_id", ""))
        if len(task_ids) > 1:
            min_target = min_task_targets.get(task_id, 0)
            if counts["task_id"][task_id] < min_target:
                value += 25.0 * (min_target - counts["task_id"][task_id])
            value += 2.5 * max(target_per_task - counts["task_id"][task_id], 0) / target_per_task
            value += 1.0 / (1 + counts["task_id"][task_id])
        argv_signature = str(feature["argv_signature"])
        value -= 2.0 * counts["argv_signature"][argv_signature]
        output_len = int(feature["output_len"])
        if 50 <= output_len <= 2000:
            value += 1.0
        elif output_len == 0:
            value -= 0.5
        elif output_len > 3000:
            value -= 1.5
        if str(feature["file_fixture"]) not in {"none", "unknown"}:
            value += 0.75
        return value

    remaining = list(questions)
    for relaxation in range(5):
        while len(selected) < target_size:
            underfilled_tasks = {
                task_id
                for task_id, target in min_task_targets.items()
                if counts["task_id"][task_id] < target
            }
            if not underfilled_tasks:
                break
            candidates = [
                question
                for question in remaining
                if str(features_by_id[str(question.get("test_id", ""))].get("task_id", "")) in underfilled_tasks
                and can_add(question, relaxation)
            ]
            if not candidates:
                break
            choice = max(candidates, key=score)
            add(choice)
            remaining.remove(choice)
        if not any(counts["task_id"][task_id] < target for task_id, target in min_task_targets.items()):
            relaxation_used = relaxation
            break

    for relaxation in range(5):
        while len(selected) < target_size:
            candidates = [question for question in remaining if can_add(question, relaxation)]
            if not candidates:
                break
            choice = max(candidates, key=score)
            add(choice)
            remaining.remove(choice)
        if len(selected) >= target_size:
            relaxation_used = relaxation
            break
    if len(selected) < target_size:
        for question in sorted(remaining, key=score, reverse=True):
            if len(selected) >= target_size:
                break
            if can_add(question, 5):
                add(question)
                emergency_simple_fill_count += 1
                relaxation_used = 5

    selected_features = [features_by_id[str(question.get("test_id", ""))] for question in selected]
    return selected, {
        "method": "balanced_diverse",
        "sample_size": sample_size,
        "sample_seed": sample_seed,
        "source_question_count": len(questions),
        "selected_question_count": len(selected),
        "requested_question_count": sample_size,
        "target_question_count": target_size,
        "underfilled_by_caps": len(selected) < target_size,
        "underfilled_by_source": False,
        "emergency_simple_fill_count": emergency_simple_fill_count,
        "relaxation_level_used": relaxation_used,
        "caps": {
            "max_branch_count": max_branch_count,
            "max_branch_fraction": max_branch_fraction,
            "max_empty_success": max_empty_success,
            "max_help_like_argv": max_help_like_argv,
            "max_help_like_argv_signature": int(config.get("max_help_like_argv_signature", 2)),
            "max_help_version": max_help_version,
            "max_long_output": max_long_output,
            "max_multi_invocation": max_multi_invocation,
            "max_simple_argv_signature": max_simple_argv_signature,
            "max_same_argv_signature": max_same_argv,
            "min_task_count": effective_min_task_count,
            "requested_min_task_count": requested_min_task_count,
            "max_task_count": max_task_count,
            "max_task_fraction": max_task_fraction,
        },
        "min_task_targets": min_task_targets,
        "type_targets": type_targets,
        "difficulty_targets": difficulty_targets,
        "source_feature_distributions": _feature_distributions(source_features),
        "selected_feature_distributions": _feature_distributions(selected_features),
        "selected_features": _selected_feature_rows(selected, features_by_id),
    }


def _select_questions(
    questions: list[dict[str, Any]],
    *,
    sample_size: int | None,
    sample_seed: int,
    stratify_fields: list[str] | None,
    sampling_config: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    config = sampling_config or {}
    method = str(config.get("method") or "stratified")
    if method in {"none", "all"}:
        return questions, {"method": "none", "source_question_count": len(questions), "selected_question_count": len(questions)}
    if method == "balanced_diverse":
        return _select_balanced_diverse_questions(
            questions,
            sample_size=sample_size,
            sample_seed=sample_seed,
            sampling_config=config,
        )
    if method == "stratified":
        return _select_stratified_questions(
            questions,
            sample_size=sample_size,
            sample_seed=sample_seed,
            stratify_fields=stratify_fields,
        )
    raise ValueError(f"Unsupported sampling method: {method}")


def _select_stratified_questions(
    questions: list[dict[str, Any]],
    *,
    sample_size: int | None,
    sample_seed: int,
    stratify_fields: list[str] | None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    if sample_size is None:
        return questions, {"method": "none"}
    if sample_size <= 0:
        raise ValueError("sample_size must be positive when provided.")
    if sample_size >= len(questions):
        return questions, {
            "method": "stratified",
            "sample_size": sample_size,
            "sample_seed": sample_seed,
            "strata": stratify_fields or [],
            "source_question_count": len(questions),
            "selected_question_count": len(questions),
            "note": "sample_size >= source_question_count; selected all questions",
        }

    fields = stratify_fields or ["question_type", "answer_shape", "branch"]
    groups: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)
    original_index = {str(question.get("test_id", "")): i for i, question in enumerate(questions)}
    for question in questions:
        groups[_question_stratum_key(question, fields)].append(question)

    rng = random.Random(sample_seed)
    shuffled_groups: dict[tuple[str, ...], list[dict[str, Any]]] = {}
    for key, rows in groups.items():
        rows_copy = list(rows)
        rng.shuffle(rows_copy)
        shuffled_groups[key] = rows_copy

    allocations = {key: 0 for key in groups}
    group_keys = sorted(groups, key=lambda key: (-len(groups[key]), key))
    if sample_size >= len(group_keys):
        for key in group_keys:
            allocations[key] = 1
        remaining = sample_size - len(group_keys)
    else:
        for key in group_keys[:sample_size]:
            allocations[key] = 1
        remaining = 0

    if remaining:
        total = len(questions)
        fractional_order: list[tuple[float, int, tuple[str, ...]]] = []
        for key in group_keys:
            capacity = len(groups[key]) - allocations[key]
            if capacity <= 0:
                continue
            expected_extra = (len(groups[key]) / total) * remaining
            base_extra = min(capacity, int(expected_extra))
            allocations[key] += base_extra
            remaining -= base_extra
            fractional_order.append((expected_extra - int(expected_extra), len(groups[key]), key))
        for _, _, key in sorted(fractional_order, key=lambda item: (-item[0], -item[1], item[2])):
            if remaining <= 0:
                break
            if allocations[key] < len(groups[key]):
                allocations[key] += 1
                remaining -= 1
        while remaining > 0:
            progressed = False
            for key in group_keys:
                if allocations[key] < len(groups[key]):
                    allocations[key] += 1
                    remaining -= 1
                    progressed = True
                    if remaining <= 0:
                        break
            if not progressed:
                break

    selected: list[dict[str, Any]] = []
    for key, count in allocations.items():
        selected.extend(shuffled_groups[key][:count])
    selected.sort(key=lambda question: original_index.get(str(question.get("test_id", "")), 10**9))

    return selected, {
        "method": "stratified",
        "sample_size": sample_size,
        "sample_seed": sample_seed,
        "strata": fields,
        "source_question_count": len(questions),
        "selected_question_count": len(selected),
        "stratum_count": len(groups),
        "allocations": {
            "|".join(key): allocations[key]
            for key in sorted(allocations)
            if allocations[key]
        },
    }


def _write_replayability(path: Path, rows: list[dict[str, Any]]) -> None:
    write_jsonl(
        path,
        (
            {
                "test_id": row.get("test_id"),
                "task_id": row.get("task_id"),
                "branch": row.get("branch"),
                "source_test": row.get("source_test"),
                "contract_replayable": bool(row.get("pytest_contract_pass")),
                "preflight_error": row.get("preflight_error", ""),
                "docker_returncode": row.get("docker_returncode"),
                "prediction_count": row.get("prediction_count"),
                "consumed_count": row.get("consumed_count"),
                "missing_prediction_calls": row.get("missing_prediction_calls"),
                "unused_predictions": row.get("unused_predictions"),
                "run_dir": row.get("run_dir", ""),
            }
            for row in rows
        ),
    )


def _write_readme(bank_dir: Path, manifest: dict[str, Any]) -> None:
    lines = [
        f"# Question Bank: `{manifest['task_id']}`",
        "",
        "This directory is a frozen source-test question bank for ProgramBench analysability.",
        "It is built once from materialized I/O and oracle pytest-contract preflight.",
        "Formal experiments should select from `questions_replayable.jsonl` instead of rebuilding the bank.",
        "",
        "## Files",
        "",
        "- `questions_all.jsonl`: source-test candidates after basic shape filtering.",
        "- `references_all.jsonl`: hidden oracle references for those candidates.",
        "- `questions_replayable.jsonl`: candidates whose oracle outputs pass the original pytest contract.",
        "- `references_replayable.jsonl`: references aligned to the replayable questions.",
        "- `replayability.jsonl`: one row per candidate with oracle preflight status.",
        "- `preflight_contract/`: raw oracle preflight diagnostics.",
        "- `manifest.json`: schema, provenance, paths, counts, and distributions.",
        "",
        "## Summary",
        "",
        f"- schema_version: `{manifest['schema_version']}`",
        f"- built_at: `{manifest['created_at']}`",
        f"- raw_records: {manifest['raw_records']}",
        f"- candidate_source_tests: {manifest['candidate_source_tests']}",
        f"- replayable_source_tests: {manifest['replayable_source_tests']}",
        f"- candidate_invocations: {manifest['candidate_invocations']}",
        f"- replayable_invocations: {manifest['replayable_invocations']}",
        "",
    ]
    bank_dir.joinpath("README.md").write_text("\n".join(lines), encoding="utf-8")


def _update_bank_root_readme(bank_root: Path) -> None:
    rows = []
    for manifest_path in sorted(bank_root.glob("*/manifest.json")):
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        rows.append(manifest)
    lines = [
        "# Analysability Question Banks",
        "",
        "Frozen per-case source-test banks live here. Bank construction is a one-time",
        "data-preparation step, not part of the formal agent workflow. Formal runs read",
        "`questions_replayable.jsonl` and then select the common-pass subset for the",
        "stage1 results under evaluation.",
        "",
        "| task_id | candidates | replayable | replayable rate | built_at |",
        "|---|---:|---:|---:|---|",
    ]
    for manifest in rows:
        candidates = int(manifest.get("candidate_source_tests", 0))
        replayable = int(manifest.get("replayable_source_tests", 0))
        rate = replayable / candidates if candidates else 0.0
        lines.append(
            f"| `{manifest.get('task_id', '')}` | {candidates} | {replayable} | "
            f"{rate:.2%} | `{manifest.get('created_at', '')}` |"
        )
    bank_root.joinpath("README.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _branch_stats(rows: list[dict[str, Any]], questions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_branch: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for row in rows:
        branch = str(row.get("branch", ""))
        by_branch[branch]["raw_records"] += 1
        if row.get("canonical_test"):
            by_branch[branch]["mapped_records"] += 1
        if row.get("shape_clean"):
            by_branch[branch]["shape_clean_records"] += 1
    for question in questions:
        branch = str(question.get("branch", ""))
        by_branch[branch]["candidate_source_tests"] += 1
        by_branch[branch]["candidate_invocations"] += int(question.get("invocation_count", 0))
    return [
        {"branch": branch, **dict(sorted(values.items()))}
        for branch, values in sorted(by_branch.items())
    ]


def _write_branch_index(path: Path, rows: list[dict[str, Any]]) -> None:
    fieldnames = [
        "branch",
        "raw_records",
        "mapped_records",
        "shape_clean_records",
        "candidate_source_tests",
        "candidate_invocations",
        "replayable_source_tests",
        "replayable_invocations",
    ]
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({field: row.get(field, 0) for field in fieldnames})


def build_question_bank(
    *,
    materialize_run_root: Path,
    task_id: str,
    bank_root: Path,
    tests_root: Path,
    exclude_hidden_path_dependencies: bool = True,
    run_preflight: bool = True,
    docker_timeout: int = 120,
    workers: int = 1,
    force: bool = False,
) -> dict[str, Any]:
    bank_dir = bank_root / task_id
    manifest_path = bank_dir / "manifest.json"
    if manifest_path.exists() and not force:
        raise FileExistsError(f"Question bank already exists: {bank_dir}; pass --force to overwrite bank files.")
    bank_dir.mkdir(parents=True, exist_ok=True)

    rows, materialized_metadata = enriched_materialized_records(
        materialize_run_root=materialize_run_root,
        task_id=task_id,
        tests_root=tests_root,
    )
    jobs_by_task_branch = load_resolved_job_metadata(materialize_run_root)
    row_reject_counts: Counter[str] = Counter()
    group_reject_counts: Counter[str] = Counter()
    grouped_rows: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for row in rows:
        row_reject_counts.update(row.get("clean_reject_reasons", []))
        if not row.get("canonical_test"):
            continue
        key = (str(row["task_id"]), str(row["branch"]), str(row["canonical_test"]))
        grouped_rows.setdefault(key, []).append(row)

    selected_groups: list[tuple[list[dict[str, Any]], dict[str, Any]]] = []
    for group in grouped_rows.values():
        reject_reasons: set[str] = set()
        for row in group:
            if not row.get("shape_clean"):
                reject_reasons.add("group_has_unclean_invocation")
            if exclude_hidden_path_dependencies and _has_hidden_path_dependency(row):
                reject_reasons.add("true_hidden_dependency")
        if reject_reasons:
            for reason in sorted(reject_reasons):
                group_reject_counts[reason] += 1
            continue
        first = group[0]
        job_metadata = jobs_by_task_branch.get((str(first.get("task_id", "")), str(first.get("branch", ""))), {})
        selected_groups.append((group, job_metadata))

    questions = [stage2_question_from_group(group, job_metadata) for group, job_metadata in selected_groups]
    references = [reference_from_test_group(group, job_metadata) for group, job_metadata in selected_groups]
    questions_path = bank_dir / "questions_all.jsonl"
    references_path = bank_dir / "references_all.jsonl"
    question_index_path = bank_dir / "question_index_all.csv"
    write_jsonl(questions_path, questions)
    write_jsonl(references_path, references)
    write_question_index(question_index_path, questions)

    replayable_questions = questions
    replayable_references = references
    replayability_rows: list[dict[str, Any]] = []
    preflight_summary: dict[str, Any] = {}
    preflight_dir = bank_dir / "preflight_contract"
    if run_preflight:
        preflight_summary = preflight_contract(
            questions_path=questions_path,
            references_path=references_path,
            out_dir=preflight_dir,
            docker_timeout=docker_timeout,
            workers=workers,
        )
        replayability_rows = load_jsonl(Path(preflight_summary["comparison_path"]))
        replayable_test_ids = {
            str(row.get("test_id", ""))
            for row in replayability_rows
            if row.get("pytest_contract_pass")
        }
        replayable_questions = [question for question in questions if str(question.get("test_id", "")) in replayable_test_ids]
        replayable_references = [reference for reference in references if str(reference.get("test_id", "")) in replayable_test_ids]
        _write_replayability(bank_dir / "replayability.jsonl", replayability_rows)
    else:
        replayability_rows = [
            {
                "test_id": question.get("test_id"),
                "task_id": question.get("task_id"),
                "branch": question.get("branch"),
                "source_test": question.get("source_test"),
                "pytest_contract_pass": None,
                "preflight_error": "not_run",
            }
            for question in questions
        ]
        _write_replayability(bank_dir / "replayability.jsonl", replayability_rows)

    replayable_questions_path = bank_dir / "questions_replayable.jsonl"
    replayable_references_path = bank_dir / "references_replayable.jsonl"
    replayable_index_path = bank_dir / "question_index_replayable.csv"
    write_jsonl(replayable_questions_path, replayable_questions)
    write_jsonl(replayable_references_path, replayable_references)
    write_question_index(replayable_index_path, replayable_questions)

    branch_stats = _branch_stats(rows, questions)
    replayable_by_branch: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for question in replayable_questions:
        branch = str(question.get("branch", ""))
        replayable_by_branch[branch]["replayable_source_tests"] += 1
        replayable_by_branch[branch]["replayable_invocations"] += int(question.get("invocation_count", 0))
    for row in branch_stats:
        row.update(replayable_by_branch.get(str(row["branch"]), {}))
    _write_branch_index(bank_dir / "branch_index.csv", branch_stats)

    manifest = {
        "schema_version": BANK_SCHEMA_VERSION,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "task_id": task_id,
        "materialize_run_root": str(materialize_run_root),
        "tests_root": str(tests_root),
        "bank_dir": str(bank_dir),
        "questions_all_path": str(questions_path),
        "references_all_path": str(references_path),
        "questions_replayable_path": str(replayable_questions_path),
        "references_replayable_path": str(replayable_references_path),
        "replayability_path": str(bank_dir / "replayability.jsonl"),
        "preflight_summary_path": str(preflight_dir / "summary.json") if run_preflight else "",
        "question_granularity": "source_test",
        "raw_records": len(rows),
        "mapped_records": sum(1 for row in rows if row.get("canonical_test")),
        "shape_clean_records": sum(1 for row in rows if row.get("shape_clean")),
        "candidate_source_tests": len(questions),
        "candidate_invocations": sum(int(question.get("invocation_count", 0)) for question in questions),
        "replayable_source_tests": len(replayable_questions),
        "replayable_invocations": sum(int(question.get("invocation_count", 0)) for question in replayable_questions),
        "selection_policy": {
            "common_pass": False,
            "hard_filter": "shape_clean",
            "exclude_hidden_path_dependencies": exclude_hidden_path_dependencies,
            "oracle_preflight_required": run_preflight,
            "sampling": "none",
        },
        "materialized_metadata": materialized_metadata,
        "row_reject_counts": dict(sorted(row_reject_counts.items())),
        "group_reject_counts": dict(sorted(group_reject_counts.items())),
        "preflight_summary": preflight_summary,
        "branch_stats": branch_stats,
        "distributions": {
            "all": _question_distributions(questions),
            "replayable": _question_distributions(replayable_questions),
        },
    }
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    _write_readme(bank_dir, manifest)
    _update_bank_root_readme(bank_root)
    return manifest


def prepare_exam_from_question_bank(
    *,
    bank_dir: Path,
    out_dir: Path,
    result_eval_paths: dict[str, Path | str],
    tests_root: Path,
    sample_size: int | None = None,
    sample_seed: int = 0,
    stratify_fields: list[str] | None = None,
    sampling_config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if not result_eval_paths:
        raise ValueError("At least one result eval path is required for common-pass exam preparation.")
    manifest = json.loads((bank_dir / "manifest.json").read_text(encoding="utf-8"))
    task_id = str(manifest["task_id"])
    questions = load_jsonl(bank_dir / "questions_replayable.jsonl")
    references = load_jsonl(bank_dir / "references_replayable.jsonl")
    references_by_test_id = {str(reference.get("test_id", "")): reference for reference in references}
    resolved_result_eval_paths = {
        label: Path(str(path).format(task_id=task_id))
        for label, path in result_eval_paths.items()
    }
    missing_result_evals = [
        f"{label}={path}"
        for label, path in resolved_result_eval_paths.items()
        if not path.exists()
    ]
    if missing_result_evals:
        raise FileNotFoundError(f"Missing result eval file(s) for {task_id}: {', '.join(missing_result_evals)}")
    active_by_branch = load_active_tests(tests_root, task_id)
    common_by_branch, common_metadata = common_pass_by_branch(resolved_result_eval_paths, active_by_branch)
    selected_questions = [
        question
        for question in questions
        if str(question.get("canonical_test", "")) in common_by_branch.get(str(question.get("branch", "")), set())
    ]
    selected_questions, sampling_metadata = _select_questions(
        selected_questions,
        sample_size=sample_size,
        sample_seed=sample_seed,
        stratify_fields=stratify_fields,
        sampling_config=sampling_config,
    )
    selected_references = [
        references_by_test_id[str(question.get("test_id", ""))]
        for question in selected_questions
        if str(question.get("test_id", "")) in references_by_test_id
    ]
    out_dir.mkdir(parents=True, exist_ok=True)
    questions_path = out_dir / "questions.jsonl"
    references_path = out_dir / "references.jsonl"
    index_path = out_dir / "question_index.csv"
    write_jsonl(questions_path, selected_questions)
    write_jsonl(references_path, selected_references)
    write_question_index(index_path, selected_questions)
    sampling_report_path = out_dir / "sampling_report.json"
    sampling_report_path.write_text(
        json.dumps(sampling_metadata, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    out_manifest = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "exam_id": task_id,
        "task_ids": [task_id],
        "question_count": len(selected_questions),
        "question_granularity": "source_test",
        "invocation_count": sum(int(question.get("invocation_count", 0)) for question in selected_questions),
        "question_bank_dir": str(bank_dir),
        "question_bank_schema_version": manifest.get("schema_version", ""),
        "questions_path": str(questions_path),
        "references_path": str(references_path),
        "question_index_path": str(index_path),
        "sampling_report_path": str(sampling_report_path),
        "tests_root": str(tests_root),
        "selection_policy": {
            "source": "question_bank_replayable",
            "common_pass": True,
            "sampling": sampling_metadata,
            "question_granularity": "source_test",
        },
        "result_eval_paths": {label: str(path) for label, path in sorted(resolved_result_eval_paths.items())},
        "common_pass_metadata": common_metadata,
        "bank_counts": {
            "replayable_source_tests": manifest.get("replayable_source_tests", 0),
            "replayable_invocations": manifest.get("replayable_invocations", 0),
        },
        "distributions": _question_distributions(selected_questions),
    }
    (out_dir / "manifest.json").write_text(
        json.dumps(out_manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return out_manifest


def prepare_pooled_exam_from_question_banks(
    *,
    bank_dirs: list[Path],
    out_dir: Path,
    result_eval_paths: dict[str, Path | str],
    tests_root: Path,
    sample_size: int | None = None,
    sample_seed: int = 0,
    stratify_fields: list[str] | None = None,
    sampling_config: dict[str, Any] | None = None,
    exam_id: str = "pooled",
) -> dict[str, Any]:
    if not result_eval_paths:
        raise ValueError("At least one result eval path is required for common-pass exam preparation.")
    if not bank_dirs:
        raise ValueError("At least one question bank is required for pooled exam preparation.")

    all_questions: list[dict[str, Any]] = []
    references_by_test_id: dict[str, dict[str, Any]] = {}
    task_ids: list[str] = []
    bank_counts: dict[str, dict[str, Any]] = {}
    result_eval_paths_by_task: dict[str, dict[str, str]] = {}
    common_pass_metadata_by_task: dict[str, Any] = {}

    for bank_dir in bank_dirs:
        manifest = json.loads((bank_dir / "manifest.json").read_text(encoding="utf-8"))
        task_id = str(manifest["task_id"])
        task_ids.append(task_id)
        questions = load_jsonl(bank_dir / "questions_replayable.jsonl")
        references = load_jsonl(bank_dir / "references_replayable.jsonl")
        references_by_test_id.update({str(reference.get("test_id", "")): reference for reference in references})
        resolved_result_eval_paths = {
            label: Path(str(path).format(task_id=task_id))
            for label, path in result_eval_paths.items()
        }
        missing_result_evals = [
            f"{label}={path}"
            for label, path in resolved_result_eval_paths.items()
            if not path.exists()
        ]
        if missing_result_evals:
            raise FileNotFoundError(f"Missing result eval file(s) for {task_id}: {', '.join(missing_result_evals)}")
        active_by_branch = load_active_tests(tests_root, task_id)
        common_by_branch, common_metadata = common_pass_by_branch(resolved_result_eval_paths, active_by_branch)
        task_common_questions = [
            question
            for question in questions
            if str(question.get("canonical_test", "")) in common_by_branch.get(str(question.get("branch", "")), set())
        ]
        all_questions.extend(task_common_questions)
        result_eval_paths_by_task[task_id] = {label: str(path) for label, path in sorted(resolved_result_eval_paths.items())}
        common_pass_metadata_by_task[task_id] = common_metadata
        bank_counts[task_id] = {
            "replayable_source_tests": manifest.get("replayable_source_tests", 0),
            "replayable_invocations": manifest.get("replayable_invocations", 0),
            "common_pass_source_tests": len(task_common_questions),
            "common_pass_invocations": sum(int(question.get("invocation_count", 0)) for question in task_common_questions),
            "question_bank_dir": str(bank_dir),
            "question_bank_schema_version": manifest.get("schema_version", ""),
        }

    selected_questions, sampling_metadata = _select_questions(
        all_questions,
        sample_size=sample_size,
        sample_seed=sample_seed,
        stratify_fields=stratify_fields,
        sampling_config=sampling_config,
    )
    selected_references = [
        references_by_test_id[str(question.get("test_id", ""))]
        for question in selected_questions
        if str(question.get("test_id", "")) in references_by_test_id
    ]
    out_dir.mkdir(parents=True, exist_ok=True)
    questions_path = out_dir / "questions.jsonl"
    references_path = out_dir / "references.jsonl"
    index_path = out_dir / "question_index.csv"
    write_jsonl(questions_path, selected_questions)
    write_jsonl(references_path, selected_references)
    write_question_index(index_path, selected_questions)
    sampling_report_path = out_dir / "sampling_report.json"
    sampling_report_path.write_text(
        json.dumps(sampling_metadata, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    selected_task_ids = sorted({str(question.get("task_id", "")) for question in selected_questions})
    out_manifest = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "exam_id": exam_id,
        "task_ids": selected_task_ids,
        "source_task_ids": sorted(task_ids),
        "question_count": len(selected_questions),
        "question_granularity": "source_test",
        "invocation_count": sum(int(question.get("invocation_count", 0)) for question in selected_questions),
        "question_bank_dirs": {task_id: bank_counts[task_id]["question_bank_dir"] for task_id in sorted(bank_counts)},
        "questions_path": str(questions_path),
        "references_path": str(references_path),
        "question_index_path": str(index_path),
        "sampling_report_path": str(sampling_report_path),
        "tests_root": str(tests_root),
        "selection_policy": {
            "source": "pooled_question_bank_replayable",
            "common_pass": True,
            "sampling": sampling_metadata,
            "question_granularity": "source_test",
        },
        "result_eval_paths_by_task": result_eval_paths_by_task,
        "common_pass_metadata_by_task": common_pass_metadata_by_task,
        "bank_counts_by_task": bank_counts,
        "distributions": _question_distributions(selected_questions),
    }
    (out_dir / "manifest.json").write_text(
        json.dumps(out_manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return out_manifest


def split_pooled_exam_pack_by_task(
    *,
    pooled_exam_dir: Path,
    out_root: Path,
) -> dict[str, dict[str, Any]]:
    pooled_manifest = json.loads((pooled_exam_dir / "manifest.json").read_text(encoding="utf-8"))
    questions = load_jsonl(pooled_exam_dir / "questions.jsonl")
    references = load_jsonl(pooled_exam_dir / "references.jsonl")
    references_by_test_id = {str(reference.get("test_id", "")): reference for reference in references}
    questions_by_task: dict[str, list[dict[str, Any]]] = {}
    for question in questions:
        task_id = str(question.get("task_id", ""))
        questions_by_task.setdefault(task_id, []).append(question)

    task_manifests: dict[str, dict[str, Any]] = {}
    for task_id, task_questions in sorted(questions_by_task.items()):
        task_dir = out_root / task_id
        task_dir.mkdir(parents=True, exist_ok=True)
        task_references = [
            references_by_test_id[str(question.get("test_id", ""))]
            for question in task_questions
            if str(question.get("test_id", "")) in references_by_test_id
        ]
        questions_path = task_dir / "questions.jsonl"
        references_path = task_dir / "references.jsonl"
        index_path = task_dir / "question_index.csv"
        write_jsonl(questions_path, task_questions)
        write_jsonl(references_path, task_references)
        write_question_index(index_path, task_questions)
        sampling_report_path = task_dir / "sampling_report.json"
        task_sampling = {
            "method": "pooled_split",
            "pooled_exam_id": pooled_manifest.get("exam_id", ""),
            "pooled_sampling_report_path": str(pooled_exam_dir / "sampling_report.json"),
            "pooled_question_count": pooled_manifest.get("question_count", 0),
            "selected_question_count": len(task_questions),
            "selected_invocation_count": sum(int(question.get("invocation_count", 0)) for question in task_questions),
            "task_id": task_id,
        }
        sampling_report_path.write_text(
            json.dumps(task_sampling, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        task_manifest = {
            "created_at": datetime.now(timezone.utc).isoformat(),
            "exam_id": task_id,
            "pooled_exam_id": pooled_manifest.get("exam_id", ""),
            "task_ids": [task_id],
            "source_task_ids": pooled_manifest.get("source_task_ids", []),
            "question_count": len(task_questions),
            "question_granularity": "source_test",
            "invocation_count": sum(int(question.get("invocation_count", 0)) for question in task_questions),
            "questions_path": str(questions_path),
            "references_path": str(references_path),
            "question_index_path": str(index_path),
            "sampling_report_path": str(sampling_report_path),
            "tests_root": pooled_manifest.get("tests_root", ""),
            "selection_policy": {
                "source": "pooled_question_bank_replayable_split_by_task",
                "pooled_selection_policy": pooled_manifest.get("selection_policy", {}),
                "question_granularity": "source_test",
            },
            "result_eval_paths": pooled_manifest.get("result_eval_paths_by_task", {}).get(task_id, {}),
            "common_pass_metadata": pooled_manifest.get("common_pass_metadata_by_task", {}).get(task_id, {}),
            "bank_counts": pooled_manifest.get("bank_counts_by_task", {}).get(task_id, {}),
            "distributions": _question_distributions(task_questions),
        }
        (task_dir / "manifest.json").write_text(
            json.dumps(task_manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        task_manifests[task_id] = task_manifest
    return task_manifests
