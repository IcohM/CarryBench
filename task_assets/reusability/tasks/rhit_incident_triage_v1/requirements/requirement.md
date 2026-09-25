Implement a downstream consumer named `reuse-consumer` in the workspace root.
It must read exactly one JSON document from stdin, write exactly one JSON document to stdout,
and return non-zero for malformed or schema-invalid input. Reuse the existing Stage1 executable
for the domain operation; orchestration, normalization, aggregation, and policy decisions belong
in the consumer. The consumer may invoke the Stage1 CLI as subprocesses. Do not fetch network data
except from a base URL explicitly supplied in the request. Update `compile.sh` so both `executable`
and `reuse-consumer` are executable after a clean build.

## Web incident triage

The request contains a `log` path and `queries`; supported queries are `{kind: status|method,
value: string}`. Run every query independently against that log. Normalize every selected row to
string `method`, string `path`, string `status`, and integer
`bytes_sent`, union duplicate rows, and sort by path, method, then status. Return `incidents`,
integer `incident_count`, and boolean `has_server_error`, which is true when any selected row has
a 5xx status. The success object contains exactly those three fields.
