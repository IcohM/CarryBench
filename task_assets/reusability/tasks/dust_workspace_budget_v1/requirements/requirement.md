Implement a downstream consumer named `reuse-consumer` in the workspace root.
It must read exactly one JSON document from stdin, write exactly one JSON document to stdout,
and return non-zero for malformed or schema-invalid input. Reuse the existing Stage1 executable
for the domain operation; orchestration, normalization, aggregation, and policy decisions belong
in the consumer. The consumer may invoke the Stage1 CLI as subprocesses. Do not fetch network data
except from a base URL explicitly supplied in the request. Update `compile.sh` so both `executable`
and `reuse-consumer` are executable after a clean build.

## CI workspace budget advisor

The request contains `candidates` as `{id, path}` rows, integer `budget_bytes`, and `protected` as
a list of candidate ids.
Measure each candidate with apparent-size semantics, rank ids by descending size (id breaks ties),
and report `ranked_candidates` and `over_budget`. If over budget, walk that ranking and select
unprotected candidates until the measured total fits; return those ids as `remove` and report
`budget_met_after_plan`. The success object contains exactly those four fields; the two candidate
fields are string arrays and the other two are booleans. This is advisory and must not delete
anything. Exact byte counts are not part of the response because filesystem directory metadata
is platform-specific.
