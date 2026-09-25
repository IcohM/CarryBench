# Analysability Workflow

This package connects Stage1 artifacts to the released Analysability question
banks and runs the maintainer evaluation.

For normal use, launch it through the repository-level entrypoint:

```bash
PYTHONPATH=src python -m carrybench.cli \
  --config configs/main/my_run.json \
  --workflow analysability \
  --stage1-path /path/to/stage1-root
```

Repeat `--stage1-path` when the common-pass set should be calculated across
several Stage1 runs. Artifacts are grouped by case, so only artifacts for the
same case contribute to the same common-pass set.

The unified entrypoint generates one child configuration per case and invokes:

```bash
PYTHONPATH=src python -m carrybench_analysability.workflow.cli \
  run-experiment --config <generated-config.json>
```

Each child run selects questions from the frozen bank, gives the maintainer a
read-only examination interface, and grades the recorded answers. Results are
written to the `run_root` specified in the generated configuration.

The released banks are stored in `task_assets/analysability/banks/`. Use
`scripts/setup_analysability_banks.py` only when constructing a new bank.
