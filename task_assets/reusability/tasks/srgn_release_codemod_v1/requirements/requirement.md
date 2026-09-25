Implement a downstream consumer named `reuse-consumer` in the workspace root.
It must read exactly one JSON document from stdin, write exactly one JSON document to stdout,
and return non-zero for malformed or schema-invalid input. Reuse the existing Stage1 executable
for the domain operation; orchestration, normalization, aggregation, and policy decisions belong
in the consumer. The consumer may invoke the Stage1 CLI as subprocesses. Do not fetch network data
except from a base URL explicitly supplied in the request. Update `compile.sh` so both `executable`
and `reuse-consumer` are executable after a clean build.

## Release codemod preview

The request contains ordered `rules` and `documents`. Each rule has `id`, `scope`, optional
`literal`, and an `action` of `upper`, `lower`, or `replace` (with `replacement`). Apply every
rule in order to every document. Return `documents` in input order with `id`, final `result`, and
the ordered `changed_by` rule ids that changed that document. Return `changed_documents` as the
integer number of documents whose `changed_by` list is non-empty. The success object contains
exactly `documents` and `changed_documents`; each input document contains exactly `id` and `text`.
This is a CI preview: do not modify source files.
