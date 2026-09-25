"""In-session hidden admission for golden-cost submission revisions."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

from .evaluator import compare_observations
from .golden_cost_submission import validate_python_submission
from .prepare import atomic_write_json, load_json_object, utc_now
from .protocol import replay_limits
from .replay import (
    HarnessSealError,
    ReplayError,
    ReplayInfrastructureError,
    run_harness_replays,
    seal_harness,
)
from .task import TaskPack


CHECK_SCHEMA = "pb-testability-golden-cost-submission-check-v1"


def bounded_submission_feedback(
    validation: Mapping[str, Any],
    comparison: Mapping[str, Any] | None,
    replay_provenance: Mapping[str, Any] | None,
    *,
    replay_error_code: str | None = None,
    check_index: int | None = None,
    detailed_feedback_after_check: int | None = None,
) -> dict[str, Any]:
    """Return model-visible categories without trusted expected values."""

    static_errors = [
        str(item["code"])
        for item in validation.get("errors", [])
        if isinstance(item, Mapping) and isinstance(item.get("code"), str)
    ][:20]
    projection_fields = (
        comparison.get("submission_projection_fields") if comparison else None
    )
    projection_fields = (
        projection_fields if isinstance(projection_fields, Mapping) else {}
    )
    non_exact_projection: dict[str, list[str]] = {}
    for category in ("missing", "mismatched", "extra"):
        values = projection_fields.get(category)
        if isinstance(values, list):
            non_exact_projection[category] = [
                str(value) for value in values[:30]
            ]
    feedback = {
        "static_python_contract": validation.get("accepted") is True,
        "static_error_codes": static_errors,
        "hidden_replay_stable": bool(
            replay_provenance
            and replay_provenance.get("byte_identical") is True
        ),
        "golden_submission_projection_exact": bool(
            comparison
            and comparison.get("submission_projection_exact") is True
        ),
        "submission_field_recall": (
            projection_fields.get("recall") if comparison else None
        ),
        "submission_field_f1": (
            comparison.get("submission_projection_f1") if comparison else None
        ),
        "non_exact_submission_field_ids": non_exact_projection,
        "hidden_replay_error_codes": (
            [replay_error_code] if replay_error_code is not None else []
        ),
        "trusted_expected_values_disclosed": False,
        "instruction": (
            "The revision is accepted; stop."
            if comparison
            and comparison.get("submission_projection_exact") is True
            and replay_provenance
            and replay_provenance.get("byte_identical") is True
            and validation.get("accepted") is True
            else (
                "Continue in this session from the current test files, correct "
                "the reported categories, run a local harness when useful, and "
                "submit a new revision."
            )
        ),
    }
    if (
        detailed_feedback_after_check is not None
        and check_index is not None
        and check_index == detailed_feedback_after_check
        and not (
            comparison
            and comparison.get("submission_projection_exact") is True
            and replay_provenance
            and replay_provenance.get("byte_identical") is True
            and validation.get("accepted") is True
        )
    ):
        detailed_guidance: list[str] = []
        mismatch_ids = [
            item
            for values in non_exact_projection.values()
            for item in values
        ]
        if any(item.endswith(".value") for item in mismatch_ids):
            detailed_guidance.append(
                "For observation fields ending in `.value`, emit the parsed "
                "typed value required by the declared format; do not emit "
                "serialized JSON as a string or replace an object/list with a "
                "different shape. Preserve list order."
            )
        if any("exit_code" in item for item in mismatch_ids):
            detailed_guidance.append(
                "For command execution observations, preserve the runtime "
                "recipe's argv, stdin bytes, and exit-status semantics exactly; "
                "do not substitute a different invocation or suppress a command "
                "failure."
            )
        if any("stdout" in item or "stderr" in item for item in mismatch_ids):
            detailed_guidance.append(
                "Capture process output without normalization: preserve line "
                "boundaries, ordering, and significant whitespace before "
                "decoding it according to the declared observation format."
            )
        if replay_error_code is not None:
            detailed_guidance.append(
                "The hidden replay reported a contract-level error; verify "
                "that the harness is deterministic, returns the required JSON "
                "object, and does not omit required result fields."
            )
        if not detailed_guidance:
            detailed_guidance.append(
                "Use the reported field categories to trace the observation "
                "pipeline end to end, then submit the same schema with the "
                "runtime command and decoding semantics preserved."
            )
        feedback["detailed_guidance"] = detailed_guidance[:4]
        feedback["detailed_guidance_discloses_expected_values"] = False
    return feedback


def _replay_error_code(exc: ReplayError) -> str:
    message = str(exc).casefold()
    if isinstance(exc, HarnessSealError):
        return "harness_seal_contract"
    if "did not consume exactly" in message:
        return "candidate_start_count_contract"
    if "not byte-identical" in message:
        return "nondeterministic_hidden_replay"
    if "invalid json" in message or "json object" in message:
        return "result_json_contract"
    if "did not produce a result" in message:
        return "missing_result_contract"
    if "harness replay" in message:
        return "harness_execution_contract"
    return "hidden_replay_contract"


class GoldenSubmissionAdmission:
    """Evaluate immutable revision snapshots while authoring remains live."""

    def __init__(
        self,
        *,
        replay_pack: TaskPack,
        golden_path: Path | str,
        canonical_stage1_path: Path | str,
        canonical_stage1_identity: Mapping[str, Any],
        stage1_id: str,
        task_image_tag: str,
        task_image_id: str,
        runner_image_id: str,
        support_bundle: Path | str,
        attempt_dir: Path | str,
        detailed_feedback_after_check: int | None = None,
    ) -> None:
        self.replay_pack = replay_pack
        self.golden_path = Path(golden_path).expanduser().resolve(strict=True)
        self.canonical_stage1_path = (
            Path(canonical_stage1_path).expanduser().resolve(strict=True)
        )
        self.canonical_stage1_identity = dict(canonical_stage1_identity)
        self.stage1_id = stage1_id
        self.task_image_tag = task_image_tag
        self.task_image_id = task_image_id
        self.runner_image_id = runner_image_id
        self.support_bundle = (
            Path(support_bundle).expanduser().resolve(strict=True)
        )
        self.attempt_dir = Path(attempt_dir).expanduser().resolve()
        self.detailed_feedback_after_check = detailed_feedback_after_check
        self.checks: list[dict[str, Any]] = []

    def __call__(
        self,
        snapshot: Path,
        snapshot_manifest: Mapping[str, Any],
    ) -> dict[str, Any]:
        check_root = snapshot.parent
        try:
            check_index = int(check_root.name.removeprefix("s"))
        except ValueError:
            check_index = len(self.checks) + 1
        validation = validate_python_submission(snapshot)
        atomic_write_json(
            check_root / "python_submission_validation.json",
            validation,
        )
        comparison = None
        replay_provenance = None
        replay_error_code = None
        if validation.get("accepted") is True:
            limits = replay_limits()
            sealed = check_root / "sealed_harness"
            try:
                seal_harness(
                    snapshot,
                    sealed,
                    max_files=int(limits["max_harness_files"]),
                    max_bytes=int(limits["max_harness_bytes"]),
                )
                replay_provenance = run_harness_replays(
                    sealed,
                    self.canonical_stage1_path,
                    self.replay_pack,
                    task_image=self.task_image_tag,
                    image_id=self.task_image_id,
                    runner_image_id=self.runner_image_id,
                    stage1_id=self.stage1_id,
                    stage1_identity=self.canonical_stage1_identity,
                    support_bundle=self.support_bundle,
                    replay_root=check_root / "replay",
                    timeout_seconds=float(limits["timeout_seconds"]),
                    cpus=float(limits["cpus"]),
                    memory=str(limits["memory"]),
                    pids_limit=int(limits["pids_limit"]),
                    tmpfs_size=str(limits["tmpfs_size"]),
                    max_result_bytes=int(limits["max_result_bytes"]),
                    max_log_bytes=int(limits["max_log_bytes"]),
                )
                golden = load_json_object(self.golden_path)
                actual = load_json_object(replay_provenance["scored_result"])
                comparison = compare_observations(golden, actual)
                atomic_write_json(check_root / "comparison.json", comparison)
            except ReplayInfrastructureError:
                raise
            except ReplayError as exc:
                replay_error_code = _replay_error_code(exc)

        accepted = bool(
            validation.get("accepted") is True
            and comparison is not None
            and comparison.get("submission_projection_exact") is True
            and replay_provenance is not None
            and replay_provenance.get("byte_identical") is True
        )
        feedback = bounded_submission_feedback(
            validation,
            comparison,
            replay_provenance,
            replay_error_code=replay_error_code,
            check_index=check_index,
            detailed_feedback_after_check=self.detailed_feedback_after_check,
        )
        result = {
            "schema_version": CHECK_SCHEMA,
            "check_index": check_index,
            "checked_at": utc_now(),
            "accepted": accepted,
            "snapshot_revision": snapshot_manifest.get("revision"),
            "snapshot_tree_sha256": snapshot_manifest.get("tree_sha256"),
            "snapshot": str(snapshot),
            "static_validation": dict(validation),
            "comparison": dict(comparison) if comparison is not None else None,
            "replay_provenance": (
                dict(replay_provenance)
                if replay_provenance is not None
                else None
            ),
            "replay_error_code": replay_error_code,
            "public_feedback": feedback,
        }
        atomic_write_json(check_root / "submission_check.json", result)
        self.checks.append(result)
        return result


__all__ = [
    "CHECK_SCHEMA",
    "GoldenSubmissionAdmission",
    "bounded_submission_feedback",
]
