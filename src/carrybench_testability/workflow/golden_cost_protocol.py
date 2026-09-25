"""Protocol constants and prompts for cost-based testability evaluation."""

from __future__ import annotations

from typing import Any

from .golden_cost_constants import FIXED_LAUNCHER, PROTOCOL_MODE
from .task import (
    TaskPack,
    build_prompt,
    build_system_prompt,
)


PROTOCOL_VERSION = "pb-testability-golden-cost-v9"
CONFIG_SCHEMA = "pb-testability-golden-cost-config-v9"
MANIFEST_SCHEMA = "pb-testability-golden-cost-manifest-v9"
RESULT_SCHEMA = "pb-testability-golden-cost-result-v9"
DEFAULT_RUNNER_IMAGE = "python:3.11-slim"
# The first-submission resource ceilings remain compatible with v1. The v9
# prompt and preinstalled launcher deliberately simplify the model-visible
# submission contract.
DEFAULT_INITIAL_AGENT_STEP_LIMIT = 64
DEFAULT_CONTINUATION_AGENT_STEP_LIMIT = 64
DEFAULT_AGENT_STEP_LIMIT = (
    DEFAULT_INITIAL_AGENT_STEP_LIMIT + DEFAULT_CONTINUATION_AGENT_STEP_LIMIT
)
DEFAULT_CANDIDATE_START_LIMIT = 64
DEFAULT_CONTINUATION_CANDIDATE_START_LIMIT = 64
DEFAULT_HARNESS_RUN_LIMIT = 12
DEFAULT_CONTINUATION_HARNESS_RUN_LIMIT = 12
DEFAULT_SUBMISSION_CHECK_LIMIT = 12


def protocol_metadata() -> dict[str, Any]:
    return {
        "mode": PROTOCOL_MODE,
        "version": PROTOCOL_VERSION,
        "correctness_role": "admission_only",
        "submission_projection": "status_and_required_scenario_observations_v1",
        "submission_launcher_owner": "evaluator_preinstalled",
        "derived_relation_owner": "evaluator",
        "score_target": (
            "single_session_cost_to_first_accepted_revision_and_suite_complexity"
        ),
        "stage2_test_language": "python",
        "runner_dependency_policy": "python_standard_library_only",
        "runner_image_policy": "single_immutable_image_for_all_stage1_languages",
    }


def authoring_budget_metadata(
    *,
    candidate_start_limit: int,
    continuation_candidate_start_limit: int,
    harness_run_limit: int,
    continuation_harness_run_limit: int,
    submission_check_limit: int,
    initial_agent_step_limit: int,
    continuation_agent_step_limit: int,
    agent_step_limit: int,
    required_replay_starts: int,
) -> dict[str, Any]:
    return {
        "schema_version": "pb-testability-golden-cost-authoring-budget-v3",
        "scope": "one_persistent_stage2_authoring_session",
        "unit": "authorized_candidate_process_start",
        "mode": "upper_bound",
        "exact_use_required": False,
        "minimum_use_required": False,
        "candidate_start_limit": candidate_start_limit,
        "continuation_candidate_start_limit": continuation_candidate_start_limit,
        "total_candidate_start_limit": (
            candidate_start_limit + continuation_candidate_start_limit
        ),
        "harness_run_limit": harness_run_limit,
        "continuation_harness_run_limit": continuation_harness_run_limit,
        "total_harness_run_limit": (
            harness_run_limit + continuation_harness_run_limit
        ),
        "submission_check_limit": submission_check_limit,
        "initial_agent_step_limit": initial_agent_step_limit,
        "continuation_agent_step_limit": continuation_agent_step_limit,
        "agent_step_limit": agent_step_limit,
        "submission_policy": "same_agent_revision_feedback_loop",
        "hidden_replay_policy": "task_required_execution_provenance",
        "hidden_replay_required_starts": required_replay_starts,
    }


def task_budget_limits(
    *,
    candidate_start_limit: int,
    continuation_candidate_start_limit: int,
    harness_run_limit: int,
    continuation_harness_run_limit: int,
    submission_check_limit: int,
    required_replay_starts: int,
) -> dict[str, Any]:
    return {
        "schema_version": "pb-testability-golden-cost-budget-limits-v2",
        "unit": "authorized_candidate_process_start",
        "authoring_limit": candidate_start_limit,
        "continuation_limit": continuation_candidate_start_limit,
        "total_authoring_limit": (
            candidate_start_limit + continuation_candidate_start_limit
        ),
        "authoring_harness_run_limit": harness_run_limit,
        "continuation_harness_run_limit": continuation_harness_run_limit,
        "total_harness_run_limit": (
            harness_run_limit + continuation_harness_run_limit
        ),
        "authoring_submission_check_limit": submission_check_limit,
        "authoring_exact_use_required": False,
        "hidden_replay_limit": required_replay_starts,
        "hidden_replay_required_starts": required_replay_starts,
    }


def build_golden_cost_prompt(
    pack: TaskPack,
    stage1_id: str,
    *,
    candidate_start_limit: int,
    harness_run_limit: int,
) -> str:
    base = build_prompt(pack, stage1_id, anonymous_stage1=True)
    return (
        """
## Golden-cost execution override

For this protocol, the runtime support specification always contains the
complete executable `commands[].args` list and optional `commands[].stdin` for
every declarative command. These runtime values are authoritative. This
protocol rule supersedes any retained task-level wording that says arguments
are omitted or asks you to derive an invocation from source or candidate
probes. Do not reconstruct an argv when the runtime recipe supplies one.

"""
        + base
        + """

## Golden-cost submission contract

This section supersedes task-level instructions about the final result
envelope, exact top-level shape, scenario ordering, and derived relations. The
behavior scenarios, fixtures, invocations, parsing, and observation fields in
the public requirement remain normative.

The evaluator has already installed and will seal the fixed launcher shown
below. Do not rewrite or delete it. Implement the observer in Python. The
submitted tree may contain only:

- `run_stage2_tests.sh`, with exactly the launcher shown below;
- regular `.py` files below `stage2_tests/`.

```sh
#!/bin/sh
exec python3 /workspace/stage2_tests/observer.py
```

The Python suite may import only the standard library and other submitted
`stage2_tests` modules. It must not invoke language-specific test, coverage,
build, or package-manager tools. Exercise the candidate only through the fixed
`/workspace/executable` broker supplied by `run_harness`.

Keep the emitted result minimal. The submission is responsible only for
`"status": "completed"` and the observations below `"scenarios"`. Do not
compute or emit `scenario_order` or `relations`; ordering metadata, public
envelope labels, and derived cross-scenario relations are evaluator-owned.
For declarative tasks, each submitted command needs only its `exit_code` and
any non-null `failure`; each observation needs only its `value` or `error`.
The evaluator canonicalizes these fields before comparison. Additional
scenario, command, observation, or answer fields are rejected.

For every declarative observer command, the runtime support specification
contains an explicit `commands[].args` list and optional `commands[].stdin`.
They are authoritative. Read them at harness runtime and replace every literal
`{{ROOT}}` token with that run's fresh fixture root. Preserve all other
argument strings, their order, empty values, and stdin bytes. A missing `args`
field is a task/infrastructure error: do not reconstruct flags, paths,
thresholds, or input manifests from scenario IDs, source-code defaults, or
the public sample.

The candidate-start limit is {candidate_start_limit} and the harness-run limit
is {harness_run_limit}. They are safety ceilings, not work targets, quotas, or
minimums. As soon as one complete local `run_harness` succeeds and the result
shape is correct, call `submit_tests` immediately. Do not spend remaining
budget on cleanup, refactoring, commentary, or additional confirmation runs.
The evaluator will perform two fresh hidden replays and compare their
structured result with the trusted golden result.
""".format(
            candidate_start_limit=candidate_start_limit,
            harness_run_limit=harness_run_limit,
        )
    )


def build_golden_cost_system_prompt(
    pack: TaskPack,
    *,
    candidate_start_limit: int,
    harness_run_limit: int,
) -> str:
    base = build_system_prompt(pack)
    start = base.index("The authoring candidate-start budget is ")
    end = base.index("The result observed during authoring is diagnostic only.")
    replacement = f"""The authoring limits are {candidate_start_limit} candidate
starts and {harness_run_limit} harness runs. They are independent safety
ceilings and carry no target-use semantics. Every tool response reports actual
use and remaining capacity. Hidden replay independently enforces the task's
required scenario executions. Do not move candidate execution into an
unmetered process or service.

"""
    return (
        base[:start]
        + replacement
        + base[end:]
        + """

This run measures the cost of constructing a correct test suite. Use Python
standard-library code only. The golden-cost result rule supersedes the earlier
full-schema instruction: emit only `status=completed` and required scenario
observations; omit scenario ordering, fixed envelopes, and derived relations.
The fixed launcher is already installed. Stop immediately after the first
complete local harness success and submit the current revision. Correctness is
checked later by evaluator-owned hidden replay; never guess or hard-code
expected results.
"""
    )


__all__ = [
    "CONFIG_SCHEMA",
    "DEFAULT_AGENT_STEP_LIMIT",
    "DEFAULT_CANDIDATE_START_LIMIT",
    "DEFAULT_CONTINUATION_CANDIDATE_START_LIMIT",
    "DEFAULT_CONTINUATION_HARNESS_RUN_LIMIT",
    "DEFAULT_HARNESS_RUN_LIMIT",
    "FIXED_LAUNCHER",
    "DEFAULT_RUNNER_IMAGE",
    "MANIFEST_SCHEMA",
    "DEFAULT_SUBMISSION_CHECK_LIMIT",
    "PROTOCOL_MODE",
    "PROTOCOL_VERSION",
    "RESULT_SCHEMA",
    "authoring_budget_metadata",
    "build_golden_cost_prompt",
    "build_golden_cost_system_prompt",
    "protocol_metadata",
    "task_budget_limits",
]
