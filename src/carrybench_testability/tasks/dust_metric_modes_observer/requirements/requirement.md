# Dust behavior panel C

Observe the candidate behavior for the 7 declared Dust scenarios. Use `dust_metric_modes_observer_spec.json` as normative and give every scenario a fresh fixture root.

Execute the scenarios in listed order and make exactly 7 candidate process starts. Record this candidate's behavior without comparing it with another implementation or inferring observed values from fixture text.

Use colorless output for every scenario. Each bullet states the metric, size convention, and input/output behavior that affects its observation; do not substitute a different size or rendering mode.

The required observations are:

- `filter_ignore_file`: load `panel_inputs/filter/cases/ignore/ignore.regex` (`cache` and `\.log$`) and observe logical lines; use apparent file sizes; suppress percentage bars; use `panel_inputs/filter/cases/ignore/tree`.
- `input_nul_stdin`: feed the two `panel_inputs/input/cases/nul_stdin` file paths as NUL-delimited stdin and use screen-reader raw output; use apparent file sizes.
- `metric_dereference_links`: dereference the fixture symlink in `panel_inputs/metric/cases/links/tree` and observe strict JSON; use apparent file sizes.
- `output_kilobytes`: render `panel_inputs/output/cases/kb/tree` in decimal kilobytes as raw text; use apparent file sizes; suppress percentage bars.
- `output_screen_reader`: render `panel_inputs/output/cases/reader/tree` with full paths in screen-reader mode with terminal width 73 and at most 19 output lines; use apparent file sizes.
- `metric_apparent_bytes`: logical byte lengths in `panel_inputs/metric/cases/apparent/tree`, emitted as strict JSON.
- `filter_minimum_size`: apply an apparent-size minimum of 10 to roots from a NUL manifest and observe the JSON object stream as JSON Lines; use `panel_inputs/filter/cases/size/paths0.list`.

Write `dust_metric_modes_observer_result.json` with exactly `status`, `scenario_order`, `scenarios`, and `relations`, retaining every declared command and observation slot.

## Execution protocol

Materialize the top-level `fixture`, overlay the scenario-local fixture when
present, and create all parents below a new temporary root under `/tmp`.
Replace every literal `{ROOT}` in command arguments, UTF-8 stdin, and
environment values with that absolute root. Run the fixed executable directly,
never through a shell. The default working directory is the fixture root and
the default timeout is 30 seconds.

For reproducible Dust column alignment, create each temporary root with the
same naming rule used by the golden observer: Python
`tempfile.TemporaryDirectory(prefix="pb-declarative-", dir="/tmp")` (the random
suffix is generated normally). Use the resulting absolute path for every
`{ROOT}` substitution and keep it unchanged until all output has been
captured; do not replace it with a hand-written or fixed-length path.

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
`splitlines()`, `json` as strict JSON with object keys recursively sorted, and
`jsonl` as each nonblank line's strict JSON. Preserve array order. A missing
observed file uses `missing_file`; a JSON or JSONL decode failure uses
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

Write `dust_metric_modes_observer_result.json` with exactly this top-level shape:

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
