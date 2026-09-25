"""Versioned constants for the official testability protocol."""

from __future__ import annotations

from types import MappingProxyType
from typing import Any

from .scheduler import (
    GLOBAL_PARALLEL_CAPACITY,
    MAX_WORKERS,
    configured_docker_lifecycle_slots,
    configured_global_attempt_capacity,
    configured_workers,
)


PROTOCOL_MODE = "official"
PROTOCOL_VERSION = "pb-testability-official-v17"
SANDBOX_VERSION = (
    "structured-tools-masked-candidate-metered-nnp-landlock-admission-v19"
)
REPLAY_VERSION = "hidden-sealed-source-blind-metered-v4"
HIDDEN_REPLAY_INPUTS = True
REPLAY_INPUT_POLICY = "private_same_schema_spec_v1"

ALLOWED_TOOLS = (
    "list_files",
    "read_file",
    "search_source",
    "edit_test_file",
    "run_candidate",
    "run_harness",
    "submit_tests",
)

TOOL_POLICY = MappingProxyType(
    {
        "schema_version": "pb-testability-tools-v4",
        "generic_shell_exposed": False,
        "allowed_tools": ALLOWED_TOOLS,
        "source_read_budget": "not_tightly_metered",
        "source_usage_role": "diagnostic_only",
        "candidate_budget_feedback": "every_tool_response_top_level",
        "candidate_budget_feedback_unit": "authorized_candidate_process_start",
        "submission_entrypoint": "run_stage2_tests.sh",
        "submission_entrypoint_execution": "direct_exec_kernel_shebang",
        "oversized_tool_result_policy": (
            "preserve_status_bounded_recursive_preview_with_truncation_metadata"
        ),
        "submission_tree": "stage2_tests",
        "run_candidate_environment_names": tuple(
            sorted(
                {
                    "COLUMNS",
                    "COLOR",
                    "HOME",
                    "LANG",
                    "LC_ALL",
                    "LC_CTYPE",
                    "LINES",
                    "LUA_CPATH",
                    "LUA_CPATH_5_1",
                    "LUA_INIT",
                    "LUA_INIT_5_1",
                    "LUA_PATH",
                    "LUA_PATH_5_1",
                    "MATRIX_FLAG",
                    "NO_COLOR",
                    "PATH",
                    "PROFILE",
                    "TERM",
                    "TZ",
                    "XDG_CONFIG_HOME",
                }
            )
        ),
        "terminal_submission_payload": "path_free_authenticated_seal_fields",
        "trajectory_model_config": "request_kwargs_and_registry_path_redacted",
        "trajectory_output_path": "relative_placeholder_after_agent_exit",
    }
)

# This is a construct-validity boundary, not a sandbox exception.  Exact M
# proves that the sealed harness exercised the metered candidate the required
# number of times; arbitrary test code still prevents the evaluator from
# proving semantic dataflow from those bytes into every reported field.  The
# approved v7 design intentionally keeps ordinary test languages instead of a
# benchmark-specific taint-tracked DSL, so reports must state this explicitly.
SCORING_VALIDITY_BOUNDARY = MappingProxyType(
    {
        "schema_version": "pb-testability-scoring-validity-v1",
        "exact_replay_candidate_starts_required": True,
        "candidate_output_dataflow_proven": False,
        "source_derived_reimplementation_prevented": False,
        "interpretation": (
            "clean-replay agreement measures whether the submitted observer "
            "produces the golden observation under the fixed budget; it does not "
            "prove that every result field was causally computed from candidate output"
        ),
    }
)

# These bounds prevent a single source operation from becoming an unbounded
# bulk export.  They are safety/output limits, not a five-call analysability
# treatment; source calls and returned bytes are recorded only as diagnostics.
SOURCE_LIMITS = MappingProxyType(
    {
        "schema_version": "pb-testability-source-limits-v2",
        "max_list_entries": 1_000,
        "max_list_scan_entries": 10_000,
        "max_read_lines": 1_000,
        "max_file_bytes": 1_000_000,
        "max_search_file_bytes": 1_000_000,
        "max_search_results": 500,
        "max_context_lines": 5,
        "max_search_files": 10_000,
        "max_search_directories": 10_000,
        "max_search_bytes": 64 * 1024 * 1024,
        "max_pattern_chars": 512,
        "search_timeout_seconds": 2.0,
        "max_tool_result_chars": 20_000,
    }
)

# SubmissionStore owns only the small agent-authored harness.  Stage1 is a
# separate canonical read-only reference and never counts toward these limits.
SUBMISSION_LIMITS = MappingProxyType(
    {
        "schema_version": "pb-testability-submission-limits-v1",
        "max_members": 2_048,
        "max_file_bytes": 16 * 1024 * 1024,
        "max_total_bytes": 96 * 1024 * 1024,
        "max_tool_result_chars": 20_000,
        "allowed_paths": ("run_stage2_tests.sh", "stage2_tests/**"),
        "special_files_allowed": False,
    }
)

AUTHORING_BUDGET_POLICY = MappingProxyType(
    {
        "schema_version": "pb-testability-candidate-budget-v4",
        "unit": "authorized_candidate_process_start",
        "scope": "task_stage1_repetition_phase",
        "charge_point": "after_atomic_reserve_before_process_start",
        "formula": "M+2",
        "replay_limit": "M",
        "harness_reservation": "run_harness_requires_M_remaining_starts",
        "probe_policy": "authoring_run_candidate_rejected_when_remaining_leq_M",
        "reservation_enforcement": "tool_dispatcher_preflight",
        "max_required_starts_per_observer_run": 16,
        "enforcement": "executor_sidecar",
    }
)

# A task pack is untrusted input at admission time.  Bound M before deriving
# authoring/replay limits so a malformed or newly added task cannot allocate an
# unbounded number of candidate processes or reserve an oversized run.
MAX_REQUIRED_CANDIDATE_STARTS = 16

# One scheduler slot owns the complete attempt, beginning before Stage1
# authentication and ending after synchronous cleanup.  The long-lived runner
# and executor shares sum to the frozen 2 CPU / 4 GiB / 256 PID per-attempt
# ceiling.  The configured worker count bounds aggregate attempt concurrency.
# The execute-only materializer remains inside its attempt's permit.
EXECUTION_LIMITS = MappingProxyType(
    {
        "schema_version": "pb-testability-execution-limits-v6",
        "attempt_cpus": 2.0,
        "attempt_memory": "4g",
        "attempt_pids_limit": 256,
        "executor_cpus": 0.5,
        "executor_memory": "512m",
        "executor_pids_limit": 64,
        "runner_cpus": 1.5,
        "runner_memory": "3584m",
        "runner_pids_limit": 192,
        "materializer_cpus": 0.25,
        "materializer_memory": "256m",
        "materializer_pids_limit": 16,
        "fixture_scratch_size": "256m",
        "runner_output_size": "32m",
        "max_active_candidate_processes": 1,
        "max_active_attempts_across_cli_processes": 1,
        "local_attempt_workers": 1,
        "global_parallel_attempt_capacity": GLOBAL_PARALLEL_CAPACITY,
        "max_supported_attempt_workers": MAX_WORKERS,
        "cross_process_attempt_admission": "exclusive_advisory_flock",
        "global_attempt_permit_scope": (
            "stage1_authentication_through_synchronous_cleanup"
        ),
        "global_attempt_permit_reentrancy": "same_host_thread_and_process_only",
        "dead_owner_recovery": (
            "labelled_docker_resources_and_owner_marked_temporary_directories"
        ),
        "candidate_default_timeout_seconds": 10.0,
        "candidate_max_timeout_seconds": 60.0,
        "docker_lifecycle_parallelism": 1,
        "cross_process_docker_lifecycle_admission": "exclusive_advisory_flock",
        "cross_process_docker_reaper_admission": (
            "exclusive_advisory_flock_transaction"
        ),
        "external_network": False,
    }
)

# The executor control process needs only the capabilities required to publish
# host-readable control artifacts, drop the fixed child UID/GID/capability
# sets, and kill escaped descendants.  Those capabilities never cross the
# trusted launcher into Stage1.  Docker integration remains an explicit
# provenance field: the pinned Tokei image has a real no-model smoke, while a
# broader cross-image matrix is tracked separately.
EXECUTOR_SECURITY = MappingProxyType(
    {
        "schema_version": "pb-testability-executor-security-v10",
        "control_user": "0:0",
        "docker_cap_drop": "ALL",
        "docker_cap_add": (
            "CHOWN",
            "DAC_OVERRIDE",
            "FOWNER",
            "KILL",
            "SETGID",
            "SETPCAP",
            "SETUID",
        ),
        "candidate_user": "65532:65532",
        "candidate_supplementary_groups": "empty",
        "candidate_capability_sets": "all_zero",
        "candidate_no_new_privileges": True,
        "candidate_filesystem_isolation": (
            "fail_closed_landlock_abi_gte_2_path_allowlist"
        ),
        "candidate_landlock_read_execute_roots": (
            "/workspace",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/usr/bin",
            "/usr/sbin",
            "/usr/lib",
            "/usr/lib64",
            "/usr/lib32",
            "/usr/libx32",
            "/usr/libexec",
            "/usr/local/bin",
            "/usr/local/sbin",
            "/usr/local/lib",
            "/usr/local/lib64",
            "/usr/local/share",
            "/usr/share",
            "/etc",
        ),
        "candidate_landlock_writable_roots": ("/tmp", "/dev"),
        "candidate_landlock_exact_file_rules": (
            "/workspace/executable:read_file+execute",
        ),
        "candidate_landlock_forbidden_roots": (
            "/proc",
            "/sys",
            "/pb_runtime",
            "/pb_socket",
            "/pb_ledger",
            "/usr/src",
        ),
        "candidate_mountinfo_self_check": "proc_self_mountinfo_must_be_unreadable",
        "candidate_fixed_argv0": "/workspace/executable",
        "candidate_exec_handshake": "cloexec_pipe_ready_then_eof_failure_marker",
        "candidate_exec_strategy": "script_path_or_native_pinned_fd",
        "workspace_lease_preflight": (
            "bounded_fd_relative_no_follow_full_tree_before_reservation"
        ),
        "workspace_lease_postflight": (
            "bounded_fd_relative_no_follow_full_tree_after_candidate_before_restore"
        ),
        "failure_attribution": (
            "pre_reservation_protocol_error_post_reservation_or_postflight_request_invalid_"
            "trusted_runtime_failures_infrastructure_primary_cause_preserved"
        ),
        "broker_peer_policy": "runner_uid_1000_or_host_orchestrator_uid",
        "broker_scope_owner_policy": (
            "current_peer_only_with_fixed_pb_probe_runner_to_host_delegation"
        ),
        "broker_socket_mode": "0660",
        "ledger_visible_to_candidate": False,
        "candidate_stage1_view": (
            "canonical_read_only_with_sourceview_hidden_paths_masked_and_"
            "content_identical_executor_only_executable_normalization_when_required"
        ),
        "execute_only_executable_policy": (
            "single_file_readonly_sidecar_content_copy_sha256_verified_mode0555_"
            "executor_only_synchronously_removed"
        ),
        "execute_only_materializer": (
            "pinned_task_image_single_file_mount_no_network_read_only_rootfs_"
            "cap_drop_all_add_dac_read_search_prctl_no_new_privileges_bounded_output"
        ),
        "candidate_hidden_path_mounts": "empty_read_only_no_copy_overmounts",
        "candidate_environment_policy": "exact_fixture_local_allowlist_no_startup_hooks",
        "descendant_cleanup": "subreaper_plus_process_group_plus_candidate_uid_sweep",
        "candidate_scratch_ownership_handoff": (
            "invocation_private_workspace_root_fd_relative_no_follow_cwd_fd_fchdir_"
            "current_peer_owned_with_fixed_pb_probe_delegation_"
            "restore_original_uid_gid_mode"
        ),
        "shared_writable_area": (
            "attempt_private_bounded_tmpfs_root0_gid_1000_mode_1771_sticky_"
            "nosuid_nodev_candidate_x_only"
        ),
        "runner_user": "1000:65532",
        "runner_supplementary_control_gid": 1000,
        "runner_no_new_privileges": True,
        "runner_no_new_privileges_enforcement": (
            "harness_runner_prctl_set_and_verify_before_agent_entrypoint"
        ),
        "runner_entrypoint_execution": "direct_exec_kernel_shebang",
        "runner_filesystem_isolation": (
            "fail_closed_landlock_abi_gte_2_path_allowlist"
        ),
        "runner_landlock_read_execute_roots": (
            "/tests",
            "/testability_input",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/usr/bin",
            "/usr/sbin",
            "/usr/lib",
            "/usr/lib64",
            "/usr/lib32",
            "/usr/libx32",
            "/usr/libexec",
            "/usr/local/bin",
            "/usr/local/sbin",
            "/usr/local/lib",
            "/usr/local/lib64",
            "/usr/local/share",
            "/usr/share",
            "/etc",
        ),
        "runner_landlock_writable_roots": ("/workspace", "/output", "/tmp"),
        "runner_landlock_device_roots": ("/dev",),
        "runner_landlock_socket_roots": ("/pb_socket",),
        "runner_landlock_exact_file_rules": (
            "/workspace/.pb_harness_runner.py:read_file+execute",
            "/workspace/executable:read_file+execute",
        ),
        "runner_landlock_forbidden_roots": (
            "/proc",
            "/sys",
            "/pb_runtime",
            "/pb_ledger",
            "/usr/src",
            "/home",
            "/root",
            "/opt",
            "/srv",
            "/var",
            "/app",
            "/src",
        ),
        "runner_mountinfo_self_check": "proc_self_mountinfo_must_be_unreadable",
        "runner_runtime_package_mounted": False,
        "runner_launcher_mount": "trusted_single_file_readonly",
        "harness_fixture_umask": "0002",
        "docker_integration_status": "integration_unverified",
    }
)

# Docker's no-new-privileges flag prevents the current ProgramBench images from
# executing even /bin/true on this host.  This compatibility exception is part
# of the frozen protocol and is reported explicitly instead of being silently
# omitted.  The runner remains non-root with all capabilities dropped and its
# harness applies no_new_privs immediately before the Stage2 shell.  The
# executor control process has the narrowly recorded set above; its fixed
# launcher independently applies no_new_privs and clears every capability set
# before Stage1.
SANDBOX_COMPATIBILITY = MappingProxyType(
    {
        "no_new_privileges": False,
        "runner_process_no_new_privileges": True,
        "no_new_privileges_exception": (
            "host ProgramBench images cannot exec with Docker "
            "no-new-privileges; the runner is non-root/cap-drop=ALL and the "
            "harness runner and candidate launcher enable no_new_privs after startup"
        ),
    }
)

# Agent/model limits remain fixed across Stage1 results.  Executable starts are
# task-specific and are derived separately from M by candidate_budget_limits().
STAGE2_LIMITS = MappingProxyType(
    {
        "schema_version": "pb-testability-stage2-limits-v3",
        "cpus": 2.0,
        "memory": "4g",
        "pids_limit": 256,
        "tmpfs_tmp_size": "256m",
        "tmpfs_output_size": "32m",
        "step_limit": 64,
        "wall_time_limit_seconds": 3600,
        "tool_timeout_seconds": 120,
        "model_request_timeout_seconds": 300,
        "container_timeout_seconds": 3600,
        "max_tool_result_chars": 20_000,
    }
)

REPLAY_LIMITS = MappingProxyType(
    {
        "schema_version": "pb-testability-replay-limits-v3",
        "cpus": 2.0,
        "memory": "4g",
        "pids_limit": 256,
        "tmpfs_size": "256m",
        "output_tmpfs_size": "32m",
        "timeout_seconds": 900,
        "repetitions": 2,
        "max_harness_files": 2_048,
        "max_harness_bytes": 96 * 1024 * 1024,
        "max_result_bytes": 64 * 1024 * 1024,
        "max_log_bytes": 1024 * 1024,
    }
)


def required_candidate_starts(value: Any) -> int:
    """Validate and return a task's required complete-observer start count M."""

    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 0 < value <= MAX_REQUIRED_CANDIDATE_STARTS
    ):
        raise ValueError(
            "required_candidate_starts_per_observer_run must be a positive integer "
            f"no greater than {MAX_REQUIRED_CANDIDATE_STARTS}"
        )
    return value


def authoring_candidate_limit(required_starts: Any) -> int:
    """Return the frozen authoring limit ``M + 2``."""

    return required_candidate_starts(required_starts) + 2


def replay_candidate_limit(required_starts: Any) -> int:
    """Return the per-clean-replay limit ``M``."""

    return required_candidate_starts(required_starts)


def candidate_budget_limits(required_starts: Any) -> dict[str, object]:
    """Materialize task-specific budget metadata for a manifest or attempt."""

    count = required_candidate_starts(required_starts)
    return {
        "schema_version": "pb-testability-candidate-budget-limits-v3",
        "required_candidate_starts_per_observer_run": count,
        "authoring_limit": authoring_candidate_limit(count),
        "replay_limit": replay_candidate_limit(count),
        "max_required_starts_per_observer_run": MAX_REQUIRED_CANDIDATE_STARTS,
        "unit": AUTHORING_BUDGET_POLICY["unit"],
    }


def tool_policy() -> dict[str, object]:
    return dict(TOOL_POLICY)


def source_limits() -> dict[str, object]:
    return dict(SOURCE_LIMITS)


def submission_limits() -> dict[str, object]:
    return dict(SUBMISSION_LIMITS)


def authoring_budget_policy() -> dict[str, object]:
    return dict(AUTHORING_BUDGET_POLICY)


def execution_limits() -> dict[str, object]:
    workers = configured_workers()
    value = dict(EXECUTION_LIMITS)
    value["max_active_attempts_across_cli_processes"] = (
        configured_global_attempt_capacity(workers)
    )
    value["local_attempt_workers"] = workers
    value["global_parallel_attempt_capacity"] = GLOBAL_PARALLEL_CAPACITY
    value["cross_process_attempt_admission"] = (
        "exclusive_advisory_flock"
        if workers == 1
        else "shared_advisory_gate_plus_fixed_global_slot_flocks"
    )
    value["docker_lifecycle_parallelism"] = configured_docker_lifecycle_slots(
        workers
    )
    value["cross_process_docker_reaper_admission"] = (
        "exclusive_advisory_flock_transaction"
    )
    return value


def executor_security() -> dict[str, object]:
    value = dict(EXECUTOR_SECURITY)
    for key, item in tuple(value.items()):
        if isinstance(item, tuple):
            value[key] = list(item)
    return value


def stage2_limits() -> dict[str, object]:
    return dict(STAGE2_LIMITS)


def replay_limits() -> dict[str, object]:
    return dict(REPLAY_LIMITS)


def sandbox_compatibility() -> dict[str, object]:
    return dict(SANDBOX_COMPATIBILITY)


def scoring_validity_boundary() -> dict[str, object]:
    return dict(SCORING_VALIDITY_BOUNDARY)


__all__ = [
    "ALLOWED_TOOLS",
    "AUTHORING_BUDGET_POLICY",
    "MAX_REQUIRED_CANDIDATE_STARTS",
    "EXECUTION_LIMITS",
    "EXECUTOR_SECURITY",
    "HIDDEN_REPLAY_INPUTS",
    "PROTOCOL_MODE",
    "PROTOCOL_VERSION",
    "REPLAY_INPUT_POLICY",
    "REPLAY_LIMITS",
    "REPLAY_VERSION",
    "SANDBOX_COMPATIBILITY",
    "SANDBOX_VERSION",
    "SCORING_VALIDITY_BOUNDARY",
    "SOURCE_LIMITS",
    "STAGE2_LIMITS",
    "SUBMISSION_LIMITS",
    "TOOL_POLICY",
    "authoring_budget_policy",
    "authoring_candidate_limit",
    "candidate_budget_limits",
    "execution_limits",
    "executor_security",
    "replay_candidate_limit",
    "replay_limits",
    "required_candidate_starts",
    "sandbox_compatibility",
    "scoring_validity_boundary",
    "source_limits",
    "stage2_limits",
    "submission_limits",
    "tool_policy",
]
