Implement a downstream consumer named `reuse-consumer` in the workspace root.
It must read exactly one JSON document from stdin, write exactly one JSON document to stdout,
and return non-zero for malformed or schema-invalid input. Reuse the existing Stage1 executable
for the domain operation; orchestration, normalization, aggregation, and policy decisions belong
in the consumer. The consumer may invoke the Stage1 CLI as subprocesses. Do not fetch network data
except from a base URL explicitly supplied in the request. Update `compile.sh` so both `executable`
and `reuse-consumer` are executable after a clean build.

## Hosts profile deployment preflight

The request contains string `base_hosts` and `profiles` as `{name, records}` rows, where every
record is `{ip, hosts}` and `hosts` is a non-empty string array. For each proposed profile, start
from a private copy of `base_hosts`, add all its records in order, and inspect the resulting active
records. Return profiles in input order as
`{name, hosts}` with sorted unique hostname strings. Across proposals, a hostname owned by more
than one profile is a conflict; return `conflicts` as rows `{host, profiles}`, sorted by host with
each profiles list sorted, and boolean `deployable=false` when conflicts exist. The success object
contains exactly `profiles`, `conflicts`, and `deployable`. Each proposal is isolated and must not
alter the supplied base string outside its temporary copy.
