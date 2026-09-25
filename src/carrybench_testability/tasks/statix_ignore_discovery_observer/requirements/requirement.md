# Statix compatibility observer C

Statix compatibility observer C covers the declared behavior set below.

The runtime support spec intentionally omits complete argv vectors. Use the
following semantic requirements, the declared fixture/stdin/observation
metadata, and the fixed executable's source or help to derive each invocation.
Do not hard-code observed outputs or reconstruct them from fixture text.

Every Statix invocation must explicitly select its fixture-owned configuration. Use the scenario-specific config file or directory when the requirement names one; otherwise select the top-level `empty.toml` (using the declared relative path from a non-root cwd). Never allow ambient project configuration to choose the result.

- `stdin_config_check`: check the declared stdin with the absolute fixture-root
  config file `stdin_config/config.toml`, request errfmt, and split stdout into
  lines.
- `stderr_file`: check `rich_file/bool.nix` in the default rich format and preserve both raw output channels.
- `explicit_ignored_file`: explicitly fix
  `explicit/project/vendor/vendor.nix` while selecting
  `explicit/project/statix.toml` through its containing project directory and
  also supplying a CLI `*vendor*` ignore pattern. Both configuration sources
  therefore ignore the target; then observe that exact file.
- `errfmt_file`: from cwd `errfmt_file`, check relative `parens.nix` with the absolute empty config, request errfmt, and split stdout into lines.
- `dry_run_file`: run a file fix in dry-run mode, preserve the unified diff verbatim, and confirm the source file remains unchanged.
- `non_nix_target`: run from `nonnix`, recursively check the relative directory named `readme.txt` in errfmt, and preserve raw stdout.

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
Parse `raw` as the complete normalized string and parse `lines` with
`splitlines()`. Preserve line order. A missing observed file uses the stable
error `missing_file`; keep the surrounding scenario and command result when
an observation fails.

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
