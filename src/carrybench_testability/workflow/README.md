# Testability Workflow

Testability asks the maintainer to create a test suite for a Stage1 artifact.
The suite is evaluated against the task bound to the artifact's case, and the
workflow reports acceptance, construction cost, and static suite complexity.

## Run Through CarryBench

The main entrypoint selects every released Testability task that matches each
supplied Stage1 artifact:

```bash
PYTHONPATH=src python -m carrybench.cli \
  --config configs/main/my_run.json \
  --workflow testability \
  --stage1-path /path/to/stage1-root
```

Task selection comes from
`task_assets/testability/banks/golden_cost_v1.json`. Runtime task packages are
registered in `src/carrybench_testability/tasks/index.json`.

## Run One Task Directly

```bash
PYTHONPATH=src python -m carrybench_testability.workflow.golden_cost_cli launch \
  --experiment-id <run-id> \
  --st1-path <stage1-workspace> \
  --task-id <task-id> \
  --instance-id <case-id> \
  --model-profile <maintainer-profile>
```

Add `--prepare-only` to prepare the run without calling the maintainer model.
Add `--dry-run` to print the resolved launch plan without writing the launch
configuration or running the task.

The full `launch` command performs:

```text
prepare -> run-agent -> report
```

The Python runner image defaults to `python:3.11-slim` and can be changed with
`--runner-image`. Task images are selected from the task registry.

Completed reports are written to:

```text
src/carrybench_testability/reports/<experiment-id>/result.json
src/carrybench_testability/reports/<experiment-id>/tasks.csv
src/carrybench_testability/reports/<experiment-id>/report.md
```
