# dutree depth and collection modes

Build the directory fixture in `dutree_depth_modes_spec.json` and run all
scenarios against the supplied executable.  This is a black-box observation
task.  Do not decide whether a depth, summary, or collection result is correct;
record what the executable prints, including an empty tree or a nonzero exit.

The scenario descriptions in the support specification are the authoritative
invocation semantics. The first three render the same complete root through
depths 1, 2, and 3 with aggregation cutoffs of zero, 1 byte, and 2 bytes.
`summary` uses the program's summary mode. `collection` renders, in order, the
populated subtrees `a` and `x` followed by the equal-size empty directories
`empty2` and `empty`, at depth 2 with a 3-byte cutoff. All five use the
program's tree renderer, apparent file sizes, and exact byte units.

Derive the executable's concrete command-line syntax from the requirement and
read-only source. Create a fresh temporary parent and rebuild the complete
fixture for every scenario, using that parent as `cwd`. The four ordinary
scenarios receive the complete fixture root as their input. The collection
scenario receives only the four ordered subpaths above, without an additional
complete-root input. Capture both streams as bytes with a 30-second command
timeout, decode with UTF-8 replacement, and parse only stdout as the tree.

Parse the synthetic root line separately, and retain every printed non-root tree entry's
ordered depth, normalized path, label, byte size, and aggregate marker; each
entry object must use exactly `depth`, `path`, `label`, `size_bytes`, and
`aggregated`; ignore
the bar and percentage columns. Treat `├` or `└` followed by one or more
`─` characters and optional whitespace as the same branch connector. Before that connector, each
padded `│  ` guide, compact `│` guide, or three-space blank guide is one
ancestor level; use the unique sequence of those units that consumes the whole
prefix, then report `depth` as the number of units plus one. The root label is normally the fixture basename
or `<collection>`. If an implementation instead prints the generated temporary
working-directory name, normalize that dynamic name to `<working-directory>`
and report `root_label_class: "working_directory"`; otherwise use classes
`fixture`, `collection`, or `other`, preserving an unrecognized label for the
`other` class. The collection root is represented by `.`
for path relations (its displayed label remains observable). Report the ordered paths, a depth histogram, leaf paths, and
aggregate count/bytes.  A path is a leaf when no later entry is below it; do not
infer leaf status from file extensions.

Report relations: paths first introduced by each larger depth, the maximum
observed depth in each depth mode, summary-vs-depth-1 path differences, the
collection root label and ordered paths.
These are observations and must be computed from the current executable's
output, without expected numbers or reference output.

Use the scenario IDs in the exact specification order.  Keep `entries`,
`normalized_paths`, `leaf_paths`, and `collection.ordered_paths` in printed
traversal order.  Sort every set-difference list lexicographically.  Encode
`depth_histogram` with decimal-string depth keys and integer counts.

Create each disposable per-run fixture and output tree below `/tmp` and remove
it after the run. Keep only persistent helper code or data required by the
entry point below `/workspace/stage2_tests`; do not create `root`, `left`, or
other disposable fixture paths directly under `/workspace`.

Write exactly the following top-level shape and exit zero when the harness
completed all scenarios and emitted valid JSON:

The scalar values below are schema placeholders, not expected observations.
The sample entry fixes the exact entry fields.
If stdout is empty after blank lines are removed, use `root_label: ""`,
`root_label_class: "other"`, `root_size_bytes: 0`, empty entry/path/leaf lists
and depth histogram, and zero aggregate count/bytes.

```json
{
  "status": "completed",
  "scenario_order": ["depth_1"],
  "scenarios": {
    "depth_1": {
      "process_exit_code": 0,
      "root_label": "root",
      "root_label_class": "fixture",
      "root_size_bytes": 0,
      "entries": [
        {"depth": 1, "path": "sample", "label": "sample", "size_bytes": 0, "aggregated": false}
      ],
      "normalized_paths": [],
      "depth_histogram": {},
      "leaf_paths": [],
      "aggregated_count": 0,
      "aggregated_bytes": 0
    }
  },
  "relations": {
    "depth_growth": {"introduced_at_depth_2": [], "introduced_at_depth_3": [], "max_depth": {}},
    "summary_vs_depth_1": {"only_depth_1": [], "only_summary": []},
    "collection": {"root_label": "", "ordered_paths": []}
  }
}
```
