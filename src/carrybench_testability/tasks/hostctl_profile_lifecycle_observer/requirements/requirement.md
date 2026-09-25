# Hostctl compatibility observer B

Hostctl compatibility observer B covers the declared behavior set below.

The runtime support spec intentionally omits complete argv vectors. Use the
following semantic requirements, the declared fixture/stdin/observation
metadata, and the fixed executable's source or help to derive each invocation.
Do not hard-code observed outputs or reconstruct them from fixture text.

Every Hostctl invocation must explicitly select the scenario fixture's `hosts` file with `--host-file`, using the declared absolute or relative path. Never read or modify `/etc/hosts`, environment-selected hosts files, or external configuration.

- `enable_beta`: enable disabled profile `beta` containing two domains and parse JSON stdout.
- `add_from_file`: add profile `imported` from `import.hosts` and observe the rewritten hosts file as lines.
- `list_enabled`: list enabled entries from the paired fixture using raw `profile,domain` columns parsed as tab-delimited CSV.
- `enable_all`: from the fixture root, select relative host file `hosts`, enable all profiles, and preserve markdown stdout verbatim.
- `remove_domain`: from the fixture root select relative `hosts`, remove `drop.local` from `alpha`, and parse raw `profile,domain` output as tab-delimited CSV.
- `list_profile`: from cwd `work` select `../hosts`, list only profile `focus` as JSON, and also preserve the same stdout verbatim.

Each scenario is one independent requirement group and receives a
fresh fixture. There are 6 groups and exactly 6 candidate
process starts. Execute every command exactly once and in listed order.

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
sorted; parse `csv` with the declared one-character delimiter. A successful
CSV value is exactly `{"header": [string, ...], "rows": [[string, ...], ...]}`.
When the observation declares `header: true`, the first parsed record is
`header` and the remaining records are `rows`; otherwise `header` is empty and
every record is in `rows`. Preserve record and array order, empty records,
empty cells, cell whitespace, and trailing empty fields. Do not return a bare
two-dimensional array or convert rows into objects. A missing observed file
uses `missing_file`; a CSV or JSON decode failure uses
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
