Implement a downstream consumer named `reuse-consumer` in the workspace root.
It must read exactly one JSON document from stdin, write exactly one JSON document to stdout,
and return non-zero for malformed or schema-invalid input. Reuse the existing Stage1 executable
for the domain operation; orchestration, normalization, aggregation, and policy decisions belong
in the consumer. The consumer may invoke the Stage1 CLI as subprocesses. Do not fetch network data
except from a base URL explicitly supplied in the request. Update `compile.sh` so both `executable`
and `reuse-consumer` are executable after a clean build.

## Changed-function test scaffold manifest

Each unit identifies a Go source `path` and an `only` regular expression used by the existing
generator. Preview the generator for each unit and report the selected Go function or method target
names, not template formatting. Return units in input order as `{unit, targets}` with sorted unique
targets, where `unit` is the input unit's `id`; return their integer total as `target_count`.
The success object contains exactly `units` and `target_count`. Do not write `_test.go` files.
