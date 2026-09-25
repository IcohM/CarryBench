# Dust behavior panel D

Observe the candidate behavior for the 6 declared Dust scenarios. Use `dust_output_surfaces_observer_spec.json` as normative and give every scenario a fresh fixture root.

Execute the scenarios in listed order and make exactly 6 candidate process starts. Record this candidate's behavior without comparing it with another implementation or inferring observed values from fixture text.

Use colorless output for every scenario. Each bullet states the metric, size convention, and input/output behavior that affects its observation; do not substitute a different size or rendering mode.

The required observations are:

- `filter_invalid_regex`: apply the malformed expression `[` and record raw stderr diagnostics; use apparent file sizes; use `panel_inputs/filter/cases/error/tree`.
- `input_nul_file`: load the single tree root in `panel_inputs/input/cases/nul_file/paths0.list` and observe raw text; use apparent file sizes; suppress percentage bars.
- `metric_directories_only`: read the root from `panel_inputs/metric/cases/dirs/paths.list` and retain only directories as lines; suppress percentage bars.
- `metric_file_types`: group `panel_inputs/metric/cases/types/tree` by file extension and observe raw text; use apparent file sizes; suppress percentage bars.
- `output_full_paths`: from `panel_inputs/output/cases/paths`, render relative `tree` with full paths as strict JSON; use apparent file sizes.
- `output_skip_total`: receive `panel_inputs/output/cases/skip/tree` from a newline stdin manifest and omit the total row; use apparent file sizes; suppress percentage bars.

Write `dust_output_surfaces_observer_result.json` with exactly `status`, `scenario_order`, `scenarios`, and `relations`, retaining every declared command and observation slot.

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
`splitlines()` and `json` as strict JSON with object keys recursively sorted.
Preserve array order. A missing observed file uses `missing_file`; a JSON
decode failure uses `decode_error:<ExceptionClass>`, for example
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

Write `dust_output_surfaces_observer_result.json` with exactly this top-level shape:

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
