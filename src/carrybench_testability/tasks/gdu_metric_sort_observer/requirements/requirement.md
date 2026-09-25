# Gdu tree consistency and boundary observer

Use `gdu_metric_sort_observer_spec.json` as normative. Every scenario receives a fresh fixture root.

Run the 7 scenarios in listed order and make exactly 10 candidate process
starts. Commands within one scenario share that scenario's root and must run in
listed order. Record this candidate's behavior; do not compare it with an
upstream implementation and do not infer answers from fixture text.

For every Gdu command, use one worker, non-interactive mode, no progress or
color output, and apparent file sizes. Except where a metric bullet explicitly
requests KiB or decimal-SI formatting, use raw numeric sizes without SI or
binary unit prefixes. Empty files count as entries. Preserve complete output
order, including equal-size names, rather than selecting a representative row.
Apply each scenario's depth, import/export destination, summary mode, and
working directory in addition to that common baseline.

The requirement groups are:

- `json_invalid_import`: import `panel_inputs/json/bad.json`; preserve raw
  stdout and stderr. This distinguishes a genuine import failure from a
  harness that skipped the input.
- `metric_item_count`: enumerate the complete nested tree through depth 3
  with item counts. Preserve every ordered line, including zero-byte and
  equal-size entries.
- `topology_summarize_tree`: summarize the complete tree as one total. The
  tree contains equal-size peers and a deeper leaf; preserve every stdout line
  in order.
- `visibility_no_hidden`: suppress hidden directories through depth 4,
  export the visible tree to `panel_inputs/visibility/no_hidden.json`, and
  emit the raw summary. Score the exported JSON, stdout summary, and stderr.
- `json_roundtrip`: export the complete tree to
  `panel_inputs/json/roundtrip.json`, import that generated document from
  inside the original tree, then independently re-export the original tree to
  `panel_inputs/json/roundtrip_again.json`. Score both archives, both
  summaries, import projection, and all raw diagnostics. Paths with spaces and
  empty files are part of the complete tree.
- `metric_decimal_export`: from `panel_inputs/metric/config`, summarize the
  relative tree using KiB with decimal-SI formatting while exporting
  `panel_inputs/metric/decimal_metric.json`; then import that exact generated
  document through depth 4. Score raw stdout, stderr, and the generated file.
- `topology_relative_cwd`: from
  `panel_inputs/topology/cwd_case`, address `tree` relatively and capture
  the complete exported document at
  `panel_inputs/topology/cwd_export.json`.

Write `gdu_metric_sort_observer_result.json` with exactly `status`, `scenario_order`, `scenarios`, and `relations`, retaining every fixed command and observation slot.

## Exact declarative execution protocol

Materialize the top-level `fixture`, overlay the scenario-local fixture when
present, and create all parents below a new temporary root under `/tmp`. After
merging the two fixture layers, create directories in ascending `(path depth,
POSIX relative path)` order, then files in lexicographic POSIX-relative-path
order, then symlinks in lexicographic POSIX-relative-path order.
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
