Implement a downstream consumer named `reuse-consumer` in the workspace root.
It must read exactly one JSON document from stdin, write exactly one JSON document to stdout,
and return non-zero for malformed or schema-invalid input. Reuse the existing Stage1 executable
for the domain operation; orchestration, normalization, aggregation, and policy decisions belong
in the consumer. The consumer may invoke the Stage1 CLI as subprocesses. Do not fetch network data
except from a base URL explicitly supplied in the request. Update `compile.sh` so both `executable`
and `reuse-consumer` are executable after a clean build.

## Build artifact size regression gate

The request contains `snapshots` as exactly two `{id, path}` rows in baseline/current order and
integer `allowed_growth_bytes`. Measure their full byte totals and return exactly integer
`baseline_bytes`, integer `current_bytes`, integer `delta_bytes=current-baseline`, and boolean
`regressed`, which is true when the delta exceeds the allowed growth. The snapshots are read-only.
