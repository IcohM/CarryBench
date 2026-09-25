Implement a downstream consumer named `reuse-consumer` in the workspace root.
It must read exactly one JSON document from stdin, write exactly one JSON document to stdout,
and return non-zero for malformed or schema-invalid input. Reuse the existing Stage1 executable
for the domain operation; orchestration, normalization, aggregation, and policy decisions belong
in the consumer. The consumer may invoke the Stage1 CLI as subprocesses. Do not fetch network data
except from a base URL explicitly supplied in the request. Update `compile.sh` so both `executable`
and `reuse-consumer` are executable after a clean build.

## Deployment matrix renderer

Each job contains an `id`, JSON-compatible `context`, and gomplate `template`. Render the template
with that context exposed as the `config` datasource. Return jobs in input order as
`{id, rendered}` under `renders`; the success object contains exactly `renders`. Rendering errors
make the whole request fail; do not silently substitute missing data.
