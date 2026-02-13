Predicate extraction tool
=========================

This directory contains a prototype tool to extract leaf predicates from Falco
rules YAML and group them by field to help plan DPU offload.

Usage
-----

Install dependency:

```bash
pip install pyyaml
```

Run the extractor and save output:

```bash
./tools/extract_predicates.py rules/falco_rules.yaml > rules/predicates.json

Task A: Generate per-field rxpc inputs
-------------------------------------

This step converts `rules/predicates.json` into per-field rxpc inputs under `rules/`.
Each output file contains rxpc rules plus a comment line carrying `predicate_id`.

```bash
./tools/generate_rxpc_inputs.py \
	--predicates rules/predicates.json \
	--fields proc.args,proc.cmdline,fd.name,proc.name \
	--id-base 20000

# Or export all fields present in predicates.json:
./tools/generate_rxpc_inputs.py --predicates rules/predicates.json --all-fields
```

Outputs:
- `rules/<field>_rules.txt`
- `rules/rule_id_map.csv` (key -> rule_id mapping for runtime)
- `rules/rxpc_commands.sh` (example compile commands)
```

The output JSON contains:
- `predicates`: flat list of extracted predicate objects
- `by_field`: mapping field -> list of predicates
- `stats`: coverage/unknown counters to help iterate on extraction quality

This is still best-effort, but it now supports:
- Recursive macro expansion (with cycle protection)
- List resolution for `in (list_name)`

If `stats.predicates_unknown` is high, inspect `stats.unknown_atoms_samples` to
see which atomic expressions are not being recognized yet.

Task B: Offload prioritization + rxpc rules generation
-----------------------------------------------------

Analyze the extracted predicates, rank fields for offload, and generate:
- a machine-readable plan (`rules/offload_plan.json`)
- an rxpc input file with translated regex rules (`regex_rules/generated/falco_runtime_rules.autogen.txt`)

```bash
./tools/analyze_predicates.py \
	--predicates rules/predicates.json \
	--out-plan rules/offload_plan.json \
	--out-rxpc regex_rules/autogen/falco_runtime_rules.autogen.txt \
	--id-base 20000
```

To push one step further (per-field build artifacts + runtime mapping), add:

```bash
./tools/analyze_predicates.py \
	--predicates rules/predicates.json \
	--out-plan rules/offload_plan.json \
	--split-by-field \
	--out-rxpc-dir regex_rules/autogen/by_field \
	--out-map-json rules/offload_rule_id_map.json \
	--out-map-csv rules/offload_rule_id_map.csv \
	--id-base 20000
```

This will generate:
- `regex_rules/autogen/by_field/*.txt`: one rxpc input file per field
- `rules/offload_rule_id_map.json|csv`: mapping `rule_id -> (field, predicate_id, op, val, falco_rule, ...)`
- `regex_rules/autogen/compile_all_by_field.sh`: helper to compile all per-field inputs

You can then compile the generated rxpc file with the existing helper:

```bash
./dpu_regex_compile.sh regex_rules/autogen/falco_runtime_rules.autogen.txt falco_runtime.autogen.rof2
```

Or compile all per-field inputs:

```bash
./regex_rules/autogen/compile_all_by_field.sh
```

Tagged field-mode (single engine + single DB)
--------------------------------------------

This mode produces ONE rxpc input containing all rules, with patterns anchored
by a short `^fN\x1e` prefix (where `fN` is a stable tag derived from the sorted
field list in `rules/rule_id_map.csv`). At runtime, the engine scans each
extracted value once as `<fN>\x1e<value>` using a single DOCA regex engine/DB.

Generate the tagged rxpc input from the existing mapping CSV:

```bash
./tools/generate_tagged_rxpc_input.py \
	--mapping-csv rules/rule_id_map.csv \
	--out regex_rules/autogen/tagged.txt
```

If rxpc compilation fails due to a single giant `in (...)` alternation rule,
enable automatic splitting of large `in` rules into multiple sub-rules. The
generator will emit an alias map so runtime can treat any sub-rule match as a
hit for the original `rule_id`:

```bash
./tools/generate_tagged_rxpc_input.py \
	--mapping-csv rules/rule_id_map.csv \
	--out regex_rules/autogen/tagged.txt \
	--split-long-in \
	--alias-out regex_rules/autogen/tagged_alias.csv
```

Compile it:

```bash
./regex_rules/autogen/compile_tagged.sh
```

If compilation fails with `Not enough resources available on RXP`, split the
tagged ruleset into shards (still far fewer than per-field engines):

```bash
./regex_rules/autogen/compile_tagged_divide.sh 2
```

Then set `FALCO_DPU_REGEX_TAGGED_BINARY` to a comma-separated list of the
generated `*.rof2.binary` shard files.

Enable it at runtime:

```bash
export FALCO_DPU_REGEX_FIELD_MODE=2
export FALCO_DPU_REGEX_TAGGED_BINARY=regex_rules/autogen/falco_tagged.rof2.binary
export FALCO_DPU_REGEX_RULE_ID_MAP=rules/rule_id_map.csv
export FALCO_DPU_REGEX_TAGGED_ALIAS_CSV=regex_rules/autogen/tagged_alias.csv   # optional
```
