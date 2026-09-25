"""Outcome classes shared by coverage orchestration and trusted collection."""


class CoverageToolUnavailable(RuntimeError):
    """The selected native coverage tool/runtime is unavailable."""


class CoverageCollectorFailure(RuntimeError):
    """Trusted coverage execution or finalisation failed."""


class CoverageAgentInvalid(RuntimeError):
    """The submitted harness cannot yield a valid measured attempt."""


class CoverageAuthoringInfrastructureFailure(RuntimeError):
    """Stage2 authoring stopped for a retryable infrastructure reason."""


class CoverageArtifactContractError(RuntimeError):
    """The Stage2 author did not produce an admissible test harness."""


__all__ = [
    "CoverageAgentInvalid",
    "CoverageArtifactContractError",
    "CoverageAuthoringInfrastructureFailure",
    "CoverageCollectorFailure",
    "CoverageToolUnavailable",
]
