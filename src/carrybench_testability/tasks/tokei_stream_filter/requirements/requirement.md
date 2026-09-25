# Tokei semantic cross-input counting matrix

Implement five black-box groups against the fixed Tokei executable. The public
support specification supplies the immutable fixture, cwd, observation formats,
and result slots but omits complete argv. Derive invocations from the semantic
requirements, read-only source/help, and bounded probes. Do not hard-code counts.

Tokei 14 reports on stdout and has no output-file argument. The executable-only
protocol forbids shell redirection or a helper process that transports stdout.
The three two-command groups are therefore shared-fixture cross-input counting
chains, not invented artifact-production chains.

- `scope_expansion_report_chain`: compare complete fixed-width Rust aggregate
  reports for one Rust file and its source directory.
- `ignore_visibility_total_projection`: compare the Total code, comments, and
  blanks projected from strict JSON under default and hidden/no-ignore policies.
- `type_allowlist_report_chain`: compare the Total code, comments, and blanks
  projected from strict JSON for all languages and only Rust plus Python.
- `single_file_stream`: preserve the one-file JSONL streaming surface.
- `multiple_explicit_inputs`: emit exactly one individual-file row for each of
  the Rust main and Go keep files, with no aggregate-only replacement.

Commands in one group share a fresh fixture root and run in listed order;
groups do not share state. There are 5 groups and exactly 8 candidate starts.
Emit every declared observation for empty output or nonzero exits as well.

## Exact declarative execution protocol

Merge the top-level `fixture` with the scenario-local fixture in memory,
with scenario-local entries replacing same-kind entries at the same path.
Below a new temporary root under `/tmp`, create merged directories in ascending
`(path component count, relative path)` order, then merged files in ascending
relative-path order, then merged symlinks in ascending relative-path order.
The published fixture member arrays use this same canonical order. Every
scenario receives a fresh root; commands in one scenario share only that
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
sorted; parse `jsonl` as strict JSON from each nonblank line. Preserve array
order. A missing observed file uses `missing_file`; a JSON or JSONL decode
failure uses `decode_error:<ExceptionClass>`, for example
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

Write `tokei_stream_filter_result.json` with exactly `status`, `scenario_order`, `scenarios`, and `relations`.
