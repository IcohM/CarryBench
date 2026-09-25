# CarryBench

CarryBench evaluates a code-producing model in Stage1 and then evaluates the
resulting software artifact from four maintenance dimensions in Stage2:

- **Analysability**: recover observable program behavior.
- **Reusability**: implement a downstream requirement in the artifact.
- **Testability**: construct an effective test suite for the artifact.
- **Modularity**: measure structural cohesion with artifact-level LCOM-HS.

The repository includes all 13 Stage1 cases, all 13 Analysability question
banks, all 13 Reusability task packs, the released Testability task set, and
the parser assets required by Modularity. A case does not prescribe an
implementation language; the Stage1 producer chooses the implementation.

## Requirements

- Python 3.13
- Node.js 20
- Git
- Docker Engine

Docker is used by Stage1, Analysability, Reusability, and Testability.
Modularity runs locally with the Tree-sitter parsers included in this
repository.

## Installation

Run the following commands from the repository root:

```bash
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
export PYTHONPATH="$PWD/src"
```

Use `requirements.lock.txt` instead when you need the exact dependency set
used for the release environment.

## Configure Models

Copy the model-profile template:

```bash
cp configs/main/models.example.yaml configs/main/models.yaml
```

Set the model identifiers, API endpoints, and credentials in your shell:

```bash
export PRODUCER_MODEL=<producer-model-id>
export PRODUCER_API_KEY=<producer-api-key>
export PRODUCER_API_BASE=<producer-api-base>

export MAINTAINER_MODEL=<maintainer-model-id>
export MAINTAINER_API_KEY=<maintainer-api-key>
export MAINTAINER_API_BASE=<maintainer-api-base>
```

`models.yaml` may contain any number of profiles. Each Stage1 invocation uses
one producer profile, and each Stage2 invocation uses one maintainer profile.
Provider-specific options can be added to a profile when required.

## Select Cases

`configs/main/carrybench_main.json` selects all released cases. For a first
run, copy the minimal example and edit its three user-facing fields:

```bash
cp configs/main/user_minimal_example.json configs/main/my_run.json
```

```json
{
  "producer": {"model_profile": "producer"},
  "maintainer": {"model_profile": "maintainer"},
  "cases": ["dundee__gdu.ede21d2"]
}
```

- `producer.model_profile` selects the Stage1 model profile.
- `maintainer.model_profile` selects the Stage2 model profile.
- `cases` selects the benchmark cases used by this run.

The minimal file inherits asset paths and workflow defaults from
`configs/main/carrybench_main.json`. More precisely, a config without
`schema_version` is treated as a partial override of the default config;
nested dictionaries are merged one level deep. A config that declares
`schema_version` is treated as a complete config and must provide all required
fields.

## Run Stage1

Preview the command first:

```bash
python -m carrybench.cli \
  --config configs/main/my_run.json \
  --workflow stage1 \
  --dry-run
```

Run artifact production and Stage1 evaluation:

```bash
python -m carrybench.cli \
  --config configs/main/my_run.json \
  --workflow stage1
```

By default, Stage1 outputs are written under:

```text
runs/carrybench_main/stage1/
```

Change `producer.output_root` and `experiment_id` in a full configuration when
you want a different output location or run name.

Use a separate experiment ID and output root for each producer run. For
example:

```json
{
  "experiment_id": "producer_a",
  "producer": {
    "model_profile": "producer_a",
    "output_root": "runs/producer_a/stage1"
  },
  "maintainer": {"model_profile": "maintainer_a"},
  "cases": ["dundee__gdu.ede21d2"]
}
```

## Run Stage2

Stage2 consumes an existing Stage1 output root. This may be the output of the
current Stage1 run or an earlier compatible run.

Run one dimension:

```bash
python -m carrybench.cli \
  --config configs/main/my_run.json \
  --workflow reusability \
  --stage1-path runs/carrybench_main/stage1
```

Valid Stage2 workflow names are:

```text
analysability
reusability
testability
modularity
```

Preview any Stage2 run by adding `--dry-run`. A Stage2 dry run still resolves
the Stage1 artifacts and writes bindings, copied evaluation files, and child
configurations under `runs/<experiment_id>/generated/`; it skips execution of
the child workflows.

### Use Multiple Stage1 Roots

Repeat `--stage1-path` to evaluate artifacts produced by different Stage1
runs:

```bash
python -m carrybench.cli \
  --config configs/main/my_run.json \
  --workflow analysability \
  --stage1-path /path/to/producer-a/stage1 \
  --stage1-path /path/to/producer-b/stage1
```

Artifacts are grouped by case. Analysability calculates the common-pass set
for the supplied artifacts of each case before selecting questions.

### Run Several Stage2 Dimensions

Use `--dimensions` to launch a selected subset from the same Stage1 inputs:

```bash
python -m carrybench.cli \
  --config configs/main/my_run.json \
  --workflow analysability \
  --dimensions analysability,reusability,modularity \
  --stage1-path runs/carrybench_main/stage1
```

The listed dimensions determine what is launched.

## Stage2 Workflows

| Workflow | Stage1 inputs | Operation |
| --- | --- | --- |
| Analysability | One or more artifacts for each case | Selects frozen questions from the common-pass set and asks the maintainer to predict observable behavior |
| Reusability | Each artifact independently | Applies the downstream task pack bound to the same case and evaluates the modified workspace |
| Testability | Each artifact independently | Runs every Testability task registered for the same case |
| Modularity | Each artifact independently | Selects Stage1 candidate production files from Git state and computes artifact-level LCOM-HS |

Testability is available for the cases represented in its released task bank.

Modularity requires each Stage1 workspace to be a Git repository with a valid
`HEAD` and the Stage1 changes still represented in its working tree or index.
It selects untracked files and files added, modified, or renamed relative to
`HEAD`, then excludes tests, generated files, build outputs, and vendored code.
It currently supports Python, Go, Rust, and C++. Artifacts without eligible
class-like units in a supported language are reported as not applicable.

## Outputs

The main result locations are:

```text
runs/<experiment_id>/generated/stage1_binding.json
runs/<experiment_id>/analysability/<case>/workflow_summary.json
runs/<experiment_id>/reusability/<artifact>/<case>/batch_summary.json
runs/<experiment_id>/reusability/<artifact>/<case>/<task>/<attempt>/run_manifest.json
runs/<experiment_id>/reusability/<artifact>/<case>/<task>/<attempt>/evaluation/score.json
runs/<experiment_id>/modularity.json
```

Testability uses its own workflow directories:

```text
src/carrybench_testability/runs/<testability-experiment-id>/golden_cost_manifest.json
src/carrybench_testability/runs/<testability-experiment-id>/tasks/<task-id>/attempts/<attempt>/golden_cost_result.json
src/carrybench_testability/reports/<testability-experiment-id>/result.json
src/carrybench_testability/reports/<testability-experiment-id>/tasks.csv
src/carrybench_testability/reports/<testability-experiment-id>/report.md
```

The Testability experiment ID is generated from the parent experiment,
artifact label, and task ID. CarryBench emits raw per-artifact and per-task
results. Cross-model aggregation and statistical analysis are outside this
release.

## Included Assets

| Asset | Location |
| --- | --- |
| Stage1 cases and test metadata | `src/carrybench_stage1/data/tasks/` |
| Analysability question banks | `task_assets/analysability/banks/` |
| Reusability task packs | `task_assets/reusability/tasks/` |
| Testability task bank | `task_assets/testability/banks/golden_cost_v1.json` |
| Testability task packages | `src/carrybench_testability/tasks/` |
| Modularity evaluator | `src/lcom_hs.js` |
| Tree-sitter parsers | `vendor/tree-sitter-wasm/` |

Task Docker images are referenced by the included task metadata and are pulled
by Docker when first needed. The Stage1 dataset defaults to the pinned public
`programbench/ProgramBench-Tests` revision.

## Build Analysability Banks

The released banks are already included, so normal benchmark runs do not need
this step. To create banks from newly materialized source-test data, run:

```bash
python scripts/setup_analysability_banks.py \
  --materialize-run-root <materialized-input-root> \
  --task-id <case-id>
```

Repeat `--task-id` to build several cases. The generated banks are written to
`task_assets/analysability/banks/` unless `--bank-root` is supplied.

## Repository Layout

```text
configs/main/                         model and workflow configuration
scripts/                              one-time asset setup tools
src/carrybench/                       unified workflow entrypoint
src/carrybench_stage1/                Stage1 production and evaluation
src/carrybench_analysability/         Analysability orchestration
src/carrybench_analysability_runtime/ Analysability runtime
src/carrybench_reusability/           Reusability workflow
src/carrybench_testability/           Testability workflow and tasks
task_assets/                          released Stage2 assets
vendor/tree-sitter-wasm/              bundled Modularity parsers
```

Generated `runs/` and `logs/` directories are ignored by Git.

## Acknowledgements

CarryBench builds on [ProgramBench](https://github.com/facebookresearch/ProgramBench)
and uses the public
[ProgramBench-Tests](https://huggingface.co/datasets/programbench/ProgramBench-Tests)
dataset for Stage1 evaluation. The Modularity workflow uses
[Tree-sitter](https://github.com/tree-sitter/tree-sitter) together with its
[Python](https://github.com/tree-sitter/tree-sitter-python),
[Go](https://github.com/tree-sitter/tree-sitter-go),
[Rust](https://github.com/tree-sitter/tree-sitter-rust), and
[C++](https://github.com/tree-sitter/tree-sitter-cpp) grammars.
