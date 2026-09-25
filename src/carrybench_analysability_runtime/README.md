# Analysability Runtime

This package provides the execution layer used by the Analysability workflow.
Users normally start Analysability through `python -m carrybench.cli`; the
orchestration package imports this runtime automatically.

The main components are:

- `question_bank.py`: loads frozen banks and selects questions from the
  common-pass set.
- `runner.py`: runs the maintainer examination.
- `readonly_model.py` and `readonly_env.py`: provide the model and read-only
  workspace tools.
- `answer_sheet.py`: records answers and examination progress.
- `pytest_contract.py`: evaluates predicted behavior in the task environment.

A released bank directory contains:

```text
manifest.json
questions_replayable.jsonl
references_replayable.jsonl
```

The workflow reads these files directly; no additional bank preparation is
needed for the included cases.
