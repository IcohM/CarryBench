# Rhit compatibility observer C

Use `rhit_output_projection_observer_spec.json` as normative. Every scenario receives a fresh fixture root.

Run the 7 scenarios in listed order and make exactly 7 candidate process starts. Record this candidate's behavior; do not compare it with an upstream implementation and do not infer answers from fixture text.

For every Rhit command, use colorless output and silent loading. The scenario bullet additionally fixes its output mode, projection, filter, and detail settings; do not substitute another mode. Unless a bullet explicitly says to disable name checking, keep normal name checking enabled.

The requirement groups are:

- `algebra_status_union`: select `3xx,5xx` from a plain file and observe raw log lines; read `panel_inputs/algebra/cases/union/access.log`; use raw output; disable name checking.
- `ingest_directory`: discover both logs below `panel_inputs/ingest/cases/directory/logs` and retain raw load diagnostics; use raw output; disable name checking.
- `axis_referer`: match `ref\.example/api` and observe the matching raw records; read `panel_inputs/axis/cases/referer/access.log`; use raw output; disable name checking.
- `algebra_status_range`: from `panel_inputs/algebra/cases/range`, select the inclusive range `400-499` and parse CSV output with its first row as the header; disable name checking.
- `ingest_gzip`: ingest `panel_inputs/ingest/cases/gzip/access.log.gz` and export JSON output; use JSON output; disable name checking.
- `trend_length_three`: discover `panel_inputs/trend/cases/length3/logs`, render `status` at length 3, and retain raw diagnostics; use table output; disable name checking.
- `projection_json`: export the IPv6 record in `panel_inputs/projection/cases/json/access.log.gz` as strict JSON; use JSON output.

Write `rhit_output_projection_observer_result.json` with exactly `status`, `scenario_order`, `scenarios`, and `relations`, retaining every fixed command and observation slot.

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
record is in `rows`. Preserve record and array order, empty records, empty
cells, cell whitespace, and trailing empty fields. Do not return a bare
two-dimensional array or convert rows into objects. A missing observed file
uses `missing_file`; a CSV or JSON decode failure uses
`decode_error:<ExceptionClass>`, for example
`decode_error:JSONDecodeError`. Keep the surrounding scenario and command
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

Write `rhit_output_projection_observer_result.json` with exactly this top-level shape:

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
