Implement a downstream consumer named `reuse-consumer` in the workspace root.
It must read exactly one JSON document from stdin, write exactly one JSON document to stdout,
and return non-zero for malformed or schema-invalid input. Reuse the existing Stage1 executable
for the domain operation; orchestration, normalization, aggregation, and policy decisions belong
in the consumer. The consumer may invoke the Stage1 CLI as subprocesses. Do not fetch network data
except from a base URL explicitly supplied in the request. Update `compile.sh` so both `executable`
and `reuse-consumer` are executable after a clean build.

## Route policy compiler and validation matrix

The request contains `policies` as `{id, pattern, samples}` rows, with samples as strings. For each
policy, compile its Melody pattern, then test every sample against that same pattern. Return exactly
`policies` in input order as `{id, regex, samples}` plus boolean `all_compiled`; strip trailing line
endings from the compiler's regex string, preserve sample order, and report each sample as
`{sample, matched}` with boolean `matched`. Set `all_compiled=true` only when every policy compiled;
compilation or test errors make the request fail.
