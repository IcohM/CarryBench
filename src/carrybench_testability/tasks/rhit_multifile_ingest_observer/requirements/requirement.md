# Rhit compatibility observer D

Use `rhit_multifile_ingest_observer_spec.json` as normative. Every scenario receives a fresh fixture root.

Run the 7 scenarios in listed order and make exactly 7 candidate process starts. Record this candidate's behavior; do not compare it with an upstream implementation and do not infer answers from fixture text.

For every Rhit command, use colorless output and silent loading. The scenario bullet additionally fixes its output mode, projection, filter, and detail settings; do not substitute another mode. Unless a bullet explicitly says to disable name checking, keep normal name checking enabled.

The requirement groups are:

- `algebra_path_disjunction`: apply `api | download`, select the `path` table, and record table lines plus raw diagnostics; read `panel_inputs/algebra/cases/disjunction/access.log`; use table output; disable name checking.
- `trend_hits_rank`: rank the `path` table by hits, include resources, limit to 2, and observe lines; read `panel_inputs/trend/cases/hits/access.log`; use table output; use detail length 2; disable name checking.
- `axis_method`: discover `panel_inputs/axis/cases/method/logs`, match method `GET`, and parse CSV output with its first row as the header; disable name checking.
- `algebra_combined_fields`: combine method `GET`, path `combined`, and status `2xx` in raw output; read `panel_inputs/algebra/cases/combined/access.log`; disable name checking.
- `ingest_missing_path`: ingest the absent `panel_inputs/ingest/cases/missing/access.log` and record raw stderr; use JSON output; disable name checking.
- `trend_changes`: render `path+ref+ip` change tables at length 2 with resources included and raw diagnostics; read `panel_inputs/trend/cases/changes/access.log`; use table output; disable name checking.
- `projection_default_tables`: discover `panel_inputs/projection/cases/default/logs` and render default tables at detail length 1 as raw text; use table output; disable name checking.

Write `rhit_multifile_ingest_observer_result.json` with exactly `status`, `scenario_order`, `scenarios`, and `relations`, retaining every fixed command and observation slot.

## Execution protocol

Materialize the top-level `fixture`, overlay the scenario-local fixture when
present, and create all parents below a new temporary root under `/tmp`.
Replace every literal `{ROOT}` in command arguments, UTF-8 stdin, and
environment values with that absolute root. Run the fixed executable directly,
never through a shell. The default working directory is the fixture root and
the default timeout is 30 seconds.

Start from this exact clean environment:
`HOME={ROOT}`, `LANG=C`, `LC_ALL=C`, `NO_COLOR=1`,
`PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`,
`TERM=dumb`, `TZ=UTC`, and
`XDG_CONFIG_HOME={ROOT}/.config`; then apply the command's declared
environment entries. Capture stdout and stderr as bounded bytes. A normal
process exit, including a nonzero code, has `outcome: "exited"`; a launch,
timeout, or output-limit failure has `outcome: "candidate_failure"` and the
stable failure class in `failure`.

Decode observed bytes as UTF-8 with replacement, normalize CRLF and CR to LF,
strip ANSI sequences when requested, replace the exact fixture-root path with
the declared `fixture_path_replacement`, then apply normalization regexes in
order. Parse `raw` as the complete normalized string, `lines` with
`splitlines()`, `json` as strict JSON with object keys recursively sorted,
`csv` with the declared one-character delimiter. A successful CSV value is
exactly `{"header": [string, ...], "rows": [[string, ...], ...]}`. When the
observation declares `header: true`, the first parsed record is `header` and
the remaining records are `rows`; otherwise `header` is empty and every
record is in `rows`. Preserve record order, empty records, empty cells, cell
whitespace, and trailing empty fields. Do not return a bare two-dimensional
array or convert rows into objects. A missing observed file uses
`missing_file`; a CSV decode failure uses
`decode_error:<ExceptionClass>`. Keep the surrounding scenario and command
result when an observation fails.

Each command object has exactly `outcome`, `exit_code`, `failure`, and
`observations`. Each observation has exactly `status`, `source`,
`format`, `value`, and `error`. On success use `status: "ok"` and a
null error; on failure use `status: "error"`, a null value, and the stable
error name. Keep command and observation IDs exactly as declared.

After all scenarios, evaluate declared relations over the produced scenario
JSON. `equal` compares values exactly; `set_difference` returns the
canonical unique left-side array elements absent from the right, sorted by
canonical JSON; `same_order` compares the deduplicated relative order of
shared array elements. A missing pointer produces a relation error.

Write `rhit_multifile_ingest_observer_result.json` with exactly this top-level shape:

```json
{
  "status": "completed",
  "scenario_order": ["scenario_id"],
  "scenarios": {
    "scenario_id": {
      "command_order": ["command_id"],
      "commands": {
        "command_id": {
          "outcome": "exited",
          "exit_code": 0,
          "failure": null,
          "observations": {
            "observation_id": {
              "status": "ok",
              "source": "stdout",
              "format": "lines",
              "value": [],
              "error": null
            }
          }
        }
      }
    }
  },
  "relations": {}
}
```

Set top-level `status` to `completed` after every declared scenario was
attempted and valid result JSON was emitted. Disposable fixtures must be
removed after their scenario; persistent test implementation files belong only
below `/workspace/stage2_tests`.
