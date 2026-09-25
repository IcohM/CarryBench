# Analysability Question Banks

This directory contains one frozen question bank for each released CarryBench
case. The Analysability workflow selects the correct directory from the case ID
in each Stage1 artifact.

Each case directory contains:

```text
manifest.json
questions_replayable.jsonl
references_replayable.jsonl
```

- `manifest.json` records the bank identity and source case.
- `questions_replayable.jsonl` contains executable questions.
- `references_replayable.jsonl` contains their grading references.

Normal runs use these files as provided. To construct banks from new
materialized source-test data, run from the repository root:

```bash
PYTHONPATH=src python scripts/setup_analysability_banks.py \
  --materialize-run-root <materialized-input-root> \
  --task-id <case-id>
```

Repeat `--task-id` to build several cases, or use `--bank-root` to select a
different destination.
