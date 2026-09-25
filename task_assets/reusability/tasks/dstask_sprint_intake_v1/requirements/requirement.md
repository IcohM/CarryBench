Implement a downstream consumer named `reuse-consumer` in the workspace root.
It must read exactly one JSON document from stdin, write exactly one JSON document to stdout,
and return non-zero for malformed or schema-invalid input. Reuse the existing Stage1 executable
for the domain operation; orchestration, normalization, aggregation, and policy decisions belong
in the consumer. The consumer may invoke the Stage1 CLI as subprocesses. Do not fetch network data
except from a base URL explicitly supplied in the request. Update `compile.sh` so both `executable`
and `reuse-consumer` are executable after a clean build.

## Sprint intake transaction

The request contains `tasks` as `{summary, tag, project}` rows and one-based integer `activate_id`.
Create an ephemeral Git-backed task repository, add all tasks in order using those fields, inspect
the open queue, activate that id, then inspect the active queue. Return exactly sorted string array
`open_summaries` from the pre-activation view plus string `active_summary` and string
`active_project`. No state may escape the request.
