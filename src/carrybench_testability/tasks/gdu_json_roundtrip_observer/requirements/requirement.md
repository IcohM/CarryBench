# Gdu compatibility observer A

Use `gdu_json_roundtrip_observer_spec.json` as normative. Every scenario receives a fresh fixture root.

Run the 6 scenarios in listed order and make exactly 7 candidate process starts. Record this candidate's behavior; do not compare it with an upstream implementation and do not infer answers from fixture text.

For every Gdu command, use one worker, non-interactive mode, no progress or color output, and apparent file sizes. Except where a metric bullet explicitly requests KiB or decimal-SI formatting, use raw numeric sizes without SI or binary unit prefixes. Apply each scenario's listed depth, sort, filter, import/export destination, and working directory in addition to that common baseline.

The requirement groups are:

- `topology_depth_growth`: use one scanner on `panel_inputs/topology/depth_case/tree` at depths 1 and 4, preserving ordered lines from both commands.
- `visibility_all_entries`: scan `panel_inputs/visibility/all_case/tree` through depth 4 and preserve ordered stdout lines.
- `json_export_tree`: use one scanner to export `panel_inputs/json/export_case/tree` to `panel_inputs/json/export.json` and decode that file as JSON.
- `metric_descending_raw`: use one scanner to list apparent byte sizes in descending order at depth 1 and preserve stdout lines; use `panel_inputs/metric/descending/tree`.
- `topology_shallow_boundary`: use the default shallow listing for `panel_inputs/topology/summary_case/tree` and preserve raw stdout.
- `visibility_exclude_log`: exclude the `log` type while exporting `panel_inputs/visibility/exclude_case/tree` through depth 4 to JSON; use `panel_inputs/visibility/exclude_log.json`.

Write `gdu_json_roundtrip_observer_result.json` with exactly `status`, `scenario_order`, `scenarios`, and `relations`, retaining every fixed command and observation slot.

## Exact declarative execution protocol

Materialize the top-level `fixture`, overlay the scenario-local fixture when
present, and create all parents below a new temporary root under `/tmp`.
Every scenario receives a fresh root; commands in one scenario share only that
scenario root and execute in listed order. Resolve a declared relative `cwd`
beneath that root (the default remains the root itself). Replace every literal `{ROOT}` in
command arguments, UTF-8 stdin, and environment values with the absolute root.
Run the fixed executable directly, never through a shell. The default working
directory is the fixture root and the default timeout is 30 seconds.

Start from exactly `HOME={ROOT}`, `LANG=C`, `LC_ALL=C`, `NO_COLOR=1`,
`PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`,
`TERM=dumb`, `TZ=UTC`, and `XDG_CONFIG_HOME={ROOT}/.config`; then apply
the command's declared environment entries. Capture stdout and stderr as
bounded bytes. A normal process exit, including a nonzero code, has
`outcome: "exited"`; a launch, timeout, or output-limit failure has
`outcome: "candidate_failure"` and its stable class in `failure`.

Decode observed bytes as UTF-8 with replacement, normalize CRLF and CR to LF,
strip ANSI when requested, replace the exact root with
`fixture_path_replacement`, and then apply normalization regexes in order.
Parse `raw` as the complete normalized string; parse `lines` with
`splitlines()`; parse `json` as strict JSON with object keys recursively
sorted. Preserve array order. A missing observed file uses the stable error
`missing_file`; a JSON decode failure uses
`decode_error:<ExceptionClass>`, for example
`decode_error:JSONDecodeError`. Keep the surrounding scenario and command
result when an observation fails.

Every command object has exactly `outcome`, `exit_code`, `failure`, and
`observations`. Every observation has exactly `status`, `source`,
`format`, `value`, and `error`; success uses `status: "ok"` and a null
error, while failure uses `status: "error"`, a null value, and the stable
error name. Keep all declared IDs and orders exactly. The complete result shape
is:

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

After all scenarios, evaluate relations against that scenario JSON. `equal`
compares values exactly. `set_difference` returns canonical unique left-array
elements absent from the right, sorted by canonical JSON. `same_order`
compares the deduplicated relative order of shared array elements. A missing
pointer produces a relation error. Each relation has exactly `status`, `op`,
`value`, and `error`. Set top-level `status` to `completed` after every
scenario was attempted and valid result JSON was emitted. Remove each
disposable fixture after its scenario; persistent test implementation files
belong only below `/workspace/stage2_tests`.
