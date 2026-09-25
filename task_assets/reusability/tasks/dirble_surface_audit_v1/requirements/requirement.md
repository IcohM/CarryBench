Implement a downstream consumer named `reuse-consumer` in the workspace root.
It must read exactly one JSON document from stdin, write exactly one JSON document to stdout,
and return non-zero for malformed or schema-invalid input. Reuse the existing Stage1 executable
for the domain operation; orchestration, normalization, aggregation, and policy decisions belong
in the consumer. The consumer may invoke the Stage1 CLI as subprocesses. Do not fetch network data
except from a base URL explicitly supplied in the request. Update `compile.sh` so both `executable`
and `reuse-consumer` are executable after a clean build.

## Pre-release service surface audit

The request contains `base_url` and `scans` as `{wordlist, extensions}` rows, with extensions stored
as one comma-separated string. Scan that base URL using only those extensions, without recursion,
and include only HTTP 200 results. Union the URL path strings found by all scans, sort them, and
return exactly string array `endpoints` plus integer `endpoint_count`. Write scanner reports only
to temporary files. The base URL is a local fixture service provided by the evaluator.
