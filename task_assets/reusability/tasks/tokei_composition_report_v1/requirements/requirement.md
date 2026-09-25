Implement a downstream consumer named `reuse-consumer` in the workspace root.
It must read exactly one JSON document from stdin, write exactly one JSON document to stdout,
and return non-zero for malformed or schema-invalid input. Reuse the existing Stage1 executable
for the domain operation; orchestration, normalization, aggregation, and policy decisions belong
in the consumer. The consumer may invoke the Stage1 CLI as subprocesses. Do not fetch network data
except from a base URL explicitly supplied in the request. Update `compile.sh` so both `executable`
and `reuse-consumer` are executable after a clean build.

## Monorepo composition report

The request contains `components` as `{id, path}` rows. Measure every component path separately
with per-file JSON statistics. Return exactly `components` in input order as `{id, languages}` plus
`aggregate`; each language maps to integer `code`, `comments`, and `blanks`. `aggregate` sums those
fields by language across components. Include only actual language keys: exclude the CLI's `Total`,
`reports`, file names, children, and other presentation or summary fields.
