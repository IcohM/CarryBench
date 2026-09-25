# Testability Tasks

This directory contains the task packages used by the Testability workflow.
`index.json` maps every task ID to its case, directory, and Docker image.

Users normally run these tasks through `python -m carrybench.cli`. The
workflow reads the released task bank, matches each Stage1 artifact by case,
and loads the corresponding package from this registry.

Each task directory contains:

- `task_contract.json`: task identity and runtime contract.
- `requirements/requirement.md`: instructions presented to the maintainer.
- `requirements/spec.json`: structured public task specification.
- `<task-id>_spec.json`: execution scenarios used by the evaluator.

The task README provides a short description; `requirements/requirement.md`
contains the complete task instructions.
