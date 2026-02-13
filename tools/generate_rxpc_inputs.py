#!/usr/bin/env python3
"""Task A: generate per-field rxpc inputs from rules/predicates.json.

Why
---
Direction-B needs per-field scanning: for each *field value* extracted from an
event, we scan it once on the DPU against a small field-specific regex DB.

This tool consumes rules/predicates.json and produces:
- rules/<field>_rules.txt     (rxpc input, includes predicate_id comments)
- rules/rule_id_map.csv       (lookup used by runtime/filter engine)
- rules/rxpc_commands.sh      (example compile commands)

Notes
-----
- We only emit predicates with dpu_candidate=true.
- For `in (...)` we emit an exact-match alternation regex: ^(?:a|b|...)$
- For `icontains` we use inline (?i) prefix.

Key format (for lookup)
-----------------------
We also emit a normalized key so libsinsp can map a leaf predicate to a rule_id
without depending on fragile string formatting:

  key = field + '\x1e' + op + '\x1e' + val_norm

Where val_norm is:
- scalar: the literal string
- list: unique(sorted(items)) joined by '\x1f'

Usage
-----
./tools/generate_rxpc_inputs.py \
  --predicates rules/predicates.json \
  --fields proc.args,proc.cmdline,fd.name,proc.name \
  --id-base 20000

Or export all fields present in predicates.json:
./tools/generate_rxpc_inputs.py --predicates rules/predicates.json --all-fields
"""

from __future__ import annotations

import argparse
import csv
import os
import re
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Tuple


SEP_KEY = "\x1e"
SEP_LIST = "\x1f"


def field_to_filename(field: str) -> str:
    s = field
    s = s.replace("[", "_").replace("]", "")
    s = s.replace(".", "_")
    s = re.sub(r"[^A-Za-z0-9_\-]+", "_", s)
    s = re.sub(r"_+", "_", s).strip("_")
    return s or "field"


def escape_regex_literal(s: str) -> str:
    # rxpc input uses /.../ delimiters; escape '/' too.
    return re.escape(s).replace("/", r"\/")


def glob_to_regex(glob: str) -> str:
    out = []
    for ch in glob:
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch).replace("/", r"\/"))
    return "".join(out)


def normalize_scalar(val: Any) -> str:
    return str(val)


def normalize_list(items: List[Any]) -> List[str]:
    uniq = sorted({str(x) for x in items})
    return uniq


def make_key(field: str, op: str, val: Any) -> Tuple[str, str]:
    op = op.lower()
    if isinstance(val, list):
        norm_items = normalize_list(val)
        val_norm = SEP_LIST.join(norm_items)
    else:
        val_norm = normalize_scalar(val)
    return (field + SEP_KEY + op + SEP_KEY + val_norm, val_norm)


def predicate_to_rxpc_regex(op: str, val: Any) -> Tuple[str, str]:
    op = op.lower()

    if op == "contains":
        return escape_regex_literal(str(val)), "s"
    if op == "icontains":
        return "(?i)" + escape_regex_literal(str(val)), "s"
    if op == "startswith":
        return "^" + escape_regex_literal(str(val)), "s"
    if op == "endswith":
        return escape_regex_literal(str(val)) + "$", "s"
    if op == "glob":
        return "^" + glob_to_regex(str(val)) + "$", "s"
    if op in ("regex", "pmatch"):
        s = str(val)
        if len(s) >= 2 and s[0] == "/" and s.rfind("/") > 0:
            last = s.rfind("/")
            s = s[1:last]
        return s.replace("/", r"\/"), "s"
    if op == "in":
        if not isinstance(val, list):
            return "^" + escape_regex_literal(str(val)) + "$", "s"
        norm_items = normalize_list(val)
        if not norm_items:
            raise ValueError("empty list")
        parts = [escape_regex_literal(x) for x in norm_items]
        return "^(?:" + "|".join(parts) + ")$", "s"

    raise ValueError(f"unsupported op for rxpc translation: {op}")


def load_predicates_json(path: str) -> Dict[str, Any]:
    import json

    with open(path, "r") as f:
        return json.load(f)


def iter_dpu_candidates(doc: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
    for p in doc.get("predicates", []):
        if p.get("dpu_candidate"):
            yield p


def write_field_rules(out_path: str, field: str, rows: List[Dict[str, Any]]) -> None:
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w") as f:
        f.write(f"# field={field}\n")
        f.write("# format: rule_id, /pattern/flags\n")
        f.write("# each rule has a preceding comment with predicate_id\n")
        for r in rows:
            f.write(
                f"# predicate_id={r['predicate_id']} op={r['op']} val_norm={r['val_norm']} falco_rule={r['falco_rule']}\n"
            )
            f.write(f"{r['rule_id']}, /{r['pattern']}/{r['flags']}\n")


def write_map_csv(path: str, rows: List[Dict[str, Any]]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(
            [
                "key",
                "rule_id",
                "field",
                "op",
                "val_norm",
                "predicate_id",
                "falco_rule",
                "pattern",
                "flags",
                "list_name",
            ]
        )
        for r in rows:
            w.writerow(
                [
                    r["key"],
                    r["rule_id"],
                    r["field"],
                    r["op"],
                    r["val_norm"],
                    r["predicate_id"],
                    r.get("falco_rule", ""),
                    r["pattern"],
                    r["flags"],
                    r.get("list_name", ""),
                ]
            )


def write_commands(path: str, field_files: Dict[str, str], id_base: int) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write("#!/usr/bin/env bash\nset -euo pipefail\n")
        f.write("cd \"$(dirname \"$0\")/..\"\n")
        f.write("\n# Example rxpc compile commands (BlueField-2)\n")
        f.write("# Requires: rxpc in PATH (DOCA)\n\n")
        for field, rules_path in sorted(field_files.items()):
            safe = field_to_filename(field)
            out_base = f"regex_rules/autogen/by_field/{safe}"
            f.write(f"rxpc -V bf2 -s -f '{rules_path}' -p 0.01 -o '{out_base}'\n")
        f.write("\n# Or via the helper wrapper (writes under regex_rules/):\n")
        for field, rules_path in sorted(field_files.items()):
            safe = field_to_filename(field)
            out_name = f"autogen/by_field/{safe}.rof2"
            f.write(f"./dpu_regex_compile.sh '{rules_path}' '{out_name}'\n")
    os.chmod(path, 0o755)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--predicates", required=True)
    ap.add_argument("--fields", default=None, help="Comma-separated field list")
    ap.add_argument("--all-fields", action="store_true")
    ap.add_argument("--out-dir", default="rules", help="Directory for rules/<field>_rules.txt")
    ap.add_argument("--id-base", type=int, default=20000)
    args = ap.parse_args()

    doc = load_predicates_json(args.predicates)

    selected: Optional[set[str]] = None
    if args.all_fields:
        selected = None
    else:
        if not args.fields:
            raise SystemExit("Either --fields or --all-fields is required")
        selected = {f.strip() for f in args.fields.split(",") if f.strip()}

    # Assign stable rule_ids in deterministic order: sort by (field, predicate_id)
    candidates = list(iter_dpu_candidates(doc))
    candidates.sort(key=lambda p: (p.get("field") or "", int(p.get("id", 0))))

    next_rule_id = args.id_base
    per_field_rows: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    all_rows: List[Dict[str, Any]] = []

    for p in candidates:
        field = p.get("field")
        op = (p.get("op") or "").lower()
        val = p.get("val")
        if not field:
            continue
        if selected is not None and field not in selected:
            continue

        try:
            pattern, flags = predicate_to_rxpc_regex(op, val)
        except Exception:
            # skip untranslatable candidates
            continue

        key, val_norm = make_key(field, op, val)

        meta = p.get("meta") or {}
        row = {
            "key": key,
            "rule_id": next_rule_id,
            "field": field,
            "op": op,
            "val_norm": val_norm,
            "predicate_id": int(p.get("id")),
            "falco_rule": p.get("rule"),
            "pattern": pattern,
            "flags": flags,
            "list_name": meta.get("list") or "|".join(meta.get("lists", [])) if meta.get("lists") else "",
        }
        next_rule_id += 1

        per_field_rows[field].append(row)
        all_rows.append(row)

    field_files: Dict[str, str] = {}
    for field, rows in per_field_rows.items():
        safe = field_to_filename(field)
        out_path = os.path.join(args.out_dir, f"{safe}_rules.txt")
        write_field_rules(out_path, field, rows)
        field_files[field] = out_path

    # Global mapping used by runtime.
    write_map_csv(os.path.join(args.out_dir, "rule_id_map.csv"), all_rows)

    # Example commands.
    write_commands(os.path.join(args.out_dir, "rxpc_commands.sh"), field_files, args.id_base)

    print(f"generated_fields={len(field_files)} rules_total={len(all_rows)}")
    print(f"mapping_csv={os.path.join(args.out_dir, 'rule_id_map.csv')}")
    print(f"commands={os.path.join(args.out_dir, 'rxpc_commands.sh')}")


if __name__ == "__main__":
    main()
