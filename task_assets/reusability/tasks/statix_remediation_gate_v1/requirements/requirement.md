Implement a downstream consumer named `reuse-consumer` in the workspace root.
It must read exactly one JSON document from stdin, write exactly one JSON document to stdout,
and return non-zero for malformed or schema-invalid input. Reuse the existing Stage1 executable
for the domain operation; orchestration, normalization, aggregation, and policy decisions belong
in the consumer. The consumer may invoke the Stage1 CLI as subprocesses. Do not fetch network data
except from a base URL explicitly supplied in the request. Update `compile.sh` so both `executable`
and `reuse-consumer` are executable after a clean build.

## Nix remediation gate

The request contains `units` as `{id, source}` rows. For every unit, write its Nix source to an
isolated file, check it, apply the existing automatic fixer, and check it again. Return exactly
`units` in input order as `{id, changed, fixed, clean_after_fix}` plus boolean `all_clean`.
`changed` and `clean_after_fix` are booleans and `fixed` is the resulting source string. Preserve
the fixer's source text except that whitespace immediately before semicolons is removed; a unit
that is still not clean makes `all_clean=false`.
