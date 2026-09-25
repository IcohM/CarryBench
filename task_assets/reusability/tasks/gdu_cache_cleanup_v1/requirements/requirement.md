Implement a downstream consumer named `reuse-consumer` in the workspace root.
It must read exactly one JSON document from stdin, write exactly one JSON document to stdout,
and return non-zero for malformed or schema-invalid input. Reuse the existing Stage1 executable
for the domain operation; orchestration, normalization, aggregation, and policy decisions belong
in the consumer. The consumer may invoke the Stage1 CLI as subprocesses. Do not fetch network data
except from a base URL explicitly supplied in the request. Update `compile.sh` so both `executable`
and `reuse-consumer` are executable after a clean build.

## Build-node cache cleanup plan

The request contains `candidates` as `{id, path}` rows, integer `budget_bytes`, and `protected` as
a list of candidate ids. For each candidate directory, obtain a non-interactive apparent-size
summary. Rank by descending measured size with id as the tie-break, then choose unprotected
candidates in that order until the budget is met. Return exactly `ranked_candidates` and `remove`
as string arrays plus `over_budget` and `budget_met_after_plan` as booleans; do not delete data.
