#!/usr/bin/env python3
"""Falco rules leaf-predicate extractor.

Goal
----
Read a Falco rules YAML (with macros and lists), expand macros, resolve lists,
and extract *leaf* predicates from rule conditions.

The output JSON is intended to drive a later "direction B" pipeline:
per-field predicate inventory, DPU compilation planning, and runtime design.

Notes
-----
- Supports macro expansion (recursive, with cycle protection).
- Supports list resolution for `in (list_name)` and `field in (a,b,...)`.
- Best-effort parsing: it extracts atomic expressions but does not attempt to
  preserve full boolean semantics.

Requires: PyYAML
    pip install pyyaml

Usage:
    ./tools/extract_predicates.py rules/falco_rules.yaml > rules/predicates.json
"""
import sys
import re
import json
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple

try:
    import yaml
except Exception as e:
    sys.exit("PyYAML required: pip install pyyaml")

OP_ELIGIBLE = {
    # Good candidates to translate into regex-like DPU scans
    "contains",
    "icontains",
    "startswith",
    "endswith",
    "regex",
    "pmatch",
    "glob",
    # `in (...)` can become alternation / dictionary-like match per field
    "in",
}


BOOL_AND = "and"
BOOL_OR = "or"
BOOL_NOT = "not"


@dataclass(frozen=True)
class Token:
    kind: str
    text: str


def _is_ident(tok: Token) -> bool:
    return tok.kind == "ATOM"


def lex_condition(s: str) -> List[Token]:
    """Very small lexer:

    - parentheses as individual tokens
    - quoted strings kept intact
    - words like and/or/not recognized (case-insensitive)
    - everything else becomes an ATOM token (whitespace-delimited)
    """
    out: List[Token] = []
    i = 0
    n = len(s)
    while i < n:
        c = s[i]
        if c.isspace():
            i += 1
            continue
        if c == "(":
            out.append(Token("LPAREN", "("))
            i += 1
            continue
        if c == ")":
            out.append(Token("RPAREN", ")"))
            i += 1
            continue
        if c in ("'", '"'):
            quote = c
            j = i + 1
            escaped = False
            while j < n:
                cj = s[j]
                if escaped:
                    escaped = False
                    j += 1
                    continue
                if cj == "\\":
                    escaped = True
                    j += 1
                    continue
                if cj == quote:
                    j += 1
                    break
                j += 1
            out.append(Token("ATOM", s[i:j]))
            i = j
            continue

        # read a whitespace/paren delimited chunk
        j = i
        while j < n and (not s[j].isspace()) and s[j] not in "()":
            j += 1
        chunk = s[i:j]
        lower = chunk.lower()
        if lower in (BOOL_AND, BOOL_OR, BOOL_NOT):
            out.append(Token("BOOL", lower))
        else:
            out.append(Token("ATOM", chunk))
        i = j
    return out


def unlex(tokens: Iterable[Token]) -> str:
    parts: List[str] = []
    for t in tokens:
        if t.kind in ("LPAREN", "RPAREN"):
            parts.append(t.text)
        else:
            if parts and parts[-1] not in ("(",):
                parts.append(" ")
            parts.append(t.text)
    return "".join(parts).strip()


def looks_like_macro_ref(atom: str) -> bool:
    # Macros are typically bare identifiers with underscores; fields contain '.'
    if not atom:
        return False
    if "." in atom:
        return False
    if atom[0].isdigit():
        return False
    # avoid treating literal operators as macros
    lower = atom.lower()
    if lower in (BOOL_AND, BOOL_OR, BOOL_NOT):
        return False
    return re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", atom) is not None


def expand_macros_in_condition(
    cond: str,
    macros: Dict[str, str],
    *,
    max_depth: int = 25,
) -> str:
    """Replace standalone macro references with their expanded conditions."""

    def _expand(s: str, depth: int, stack: List[str]) -> str:
        if depth > max_depth:
            return s
        toks = lex_condition(s)
        out_toks: List[Token] = []
        for t in toks:
            if t.kind == "ATOM" and looks_like_macro_ref(t.text) and t.text in macros:
                name = t.text
                if name in stack:
                    # cycle; keep as-is
                    out_toks.append(t)
                    continue
                expanded = _expand(macros[name], depth + 1, stack + [name]).strip()
                out_toks.append(Token("ATOM", "("))
                out_toks.append(Token("ATOM", expanded))
                out_toks.append(Token("ATOM", ")"))
            else:
                out_toks.append(t)
        # We injected parens as ATOM to preserve spacing behavior; normalize into string.
        return unlex(
            Token("LPAREN", "(") if x.text == "(" and x.kind == "ATOM" else
            Token("RPAREN", ")") if x.text == ")" and x.kind == "ATOM" else
            x
            for x in out_toks
        )

    return _expand(cond, 0, [])


def strip_wrapping_parens(s: str) -> str:
    t = s.strip()
    while t.startswith("(") and t.endswith(")"):
        # only strip if parentheses balance
        depth = 0
        ok = True
        for i, c in enumerate(t):
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0 and i != len(t) - 1:
                    ok = False
                    break
        if not ok:
            break
        t = t[1:-1].strip()
    return t


def parse_atoms(cond: str) -> List[str]:
    """Extract atomic sub-expressions from a boolean expression.

    Grammar (approx):
      expr := term (('or') term)*
      term := factor (('and') factor)*
      factor := ('not') factor | primary
      primary := '(' expr ')' | atom
      atom := sequence of non-BOOL, non-paren tokens

    We don't build an AST; we only collect leaf `atom` strings.
    """
    toks = lex_condition(cond)
    i = 0
    atoms: List[str] = []

    def peek() -> Optional[Token]:
        nonlocal i
        return toks[i] if i < len(toks) else None

    def consume() -> Token:
        nonlocal i
        t = toks[i]
        i += 1
        return t

    def parse_expr() -> None:
        parse_term()
        while True:
            t = peek()
            if t and t.kind == "BOOL" and t.text == BOOL_OR:
                consume()
                parse_term()
            else:
                break

    def parse_term() -> None:
        parse_factor()
        while True:
            t = peek()
            if t and t.kind == "BOOL" and t.text == BOOL_AND:
                consume()
                parse_factor()
            else:
                break

    def parse_factor() -> None:
        t = peek()
        if t and t.kind == "BOOL" and t.text == BOOL_NOT:
            consume()
            parse_factor()
            return
        parse_primary()

    def parse_primary() -> None:
        t = peek()
        if not t:
            return
        if t.kind == "LPAREN":
            consume()
            parse_expr()
            if peek() and peek().kind == "RPAREN":
                consume()
            return
        parse_atom()

    def parse_atom() -> None:
        parts: List[Token] = []

        def consume_balanced_parens_into_parts() -> None:
            # consume a parenthesized chunk as part of the current atom
            nonlocal parts
            if not (peek() and peek().kind == "LPAREN"):
                return
            depth = 0
            while True:
                t = peek()
                if not t:
                    break
                if t.kind == "LPAREN":
                    depth += 1
                    parts.append(consume())
                    continue
                if t.kind == "RPAREN":
                    depth -= 1
                    parts.append(consume())
                    if depth <= 0:
                        break
                    continue
                parts.append(consume())

        while True:
            t = peek()
            if not t:
                break
            if t.kind == "BOOL":
                break
            if t.kind == "RPAREN":
                break

            if t.kind == "LPAREN":
                # If the atom looks like `... in (...)` / `... intersects (...)`,
                # treat the following parentheses as RHS data, not boolean grouping.
                prev = parts[-1].text.lower() if parts else ""
                if prev in ("in", "intersects"):
                    consume_balanced_parens_into_parts()
                    continue
                break

            parts.append(consume())
        if parts:
            atoms.append(unlex(parts))

    parse_expr()
    return [strip_wrapping_parens(a) for a in atoms if a and a.strip()]


OP_RE = re.compile(
    r"^(?P<field>[A-Za-z0-9_.\[\]]+)\s*(?P<op>in|intersects|icontains|contains|startswith|endswith|glob|regex|pmatch|=|!=|>=|<=|>|<)\s*(?P<val>.+)$",
    re.IGNORECASE,
)
EXISTS_RE = re.compile(r"^(?P<field>[A-Za-z0-9_.\[\]]+)\s+(?P<op>exists)$", re.IGNORECASE)


def split_csv_items(s: str) -> List[str]:
    """Split comma-separated items while respecting quotes."""
    items: List[str] = []
    buf: List[str] = []
    i = 0
    n = len(s)
    quote: Optional[str] = None
    escaped = False
    while i < n:
        c = s[i]
        if quote:
            buf.append(c)
            if escaped:
                escaped = False
            elif c == "\\":
                escaped = True
            elif c == quote:
                quote = None
            i += 1
            continue

        if c in ("'", '"'):
            quote = c
            buf.append(c)
            i += 1
            continue
        if c == ",":
            items.append("".join(buf).strip())
            buf = []
            i += 1
            continue
        buf.append(c)
        i += 1
    if buf:
        items.append("".join(buf).strip())
    return [x for x in items if x]


def normalize_item(s: str) -> str:
    t = s.strip()
    if (t.startswith("\"") and t.endswith("\"")) or (t.startswith("'") and t.endswith("'")):
        t = t[1:-1]
    return t


def resolve_list_value(val_text: str, lists: Dict[str, List[Any]]) -> Tuple[Any, Optional[str]]:
    """Resolve `in (...)` RHS.

    Returns: (value, resolved_from_list_name)
    - If RHS is a single list name, expands to that list's items.
    - Otherwise returns a list of normalized items.
    """
    v = val_text.strip()
    if v.startswith("(") and v.endswith(")"):
        inner = v[1:-1].strip()
        parts = split_csv_items(inner)
        if len(parts) == 1:
            maybe_list = normalize_item(parts[0])
            if maybe_list in lists:
                return [normalize_item(str(x)) for x in lists[maybe_list]], maybe_list

        # Multi-item list: expand any element that references a known list.
        expanded: List[str] = []
        list_refs: List[str] = []
        for part in parts:
            item = normalize_item(part)
            if item in lists:
                list_refs.append(item)
                expanded.extend([normalize_item(str(x)) for x in lists[item]])
            else:
                expanded.append(item)
        # We can't return multiple list names in the legacy second return value.
        # Caller can inspect `meta` if needed.
        return expanded, None if not list_refs else ",".join(list_refs)

    # allow bare list name (rare)
    maybe_list = normalize_item(v)
    if maybe_list in lists:
        return [normalize_item(str(x)) for x in lists[maybe_list]], maybe_list
    return normalize_item(v), None


def classify_leaf(leaf: str, lists: Dict[str, List[Any]]) -> Tuple[Optional[str], Optional[str], Any, Dict[str, Any]]:
    meta: Dict[str, Any] = {}
    l = strip_wrapping_parens(leaf.strip())

    m = EXISTS_RE.match(l)
    if m:
        return m.group("field"), "exists", True, meta

    m = OP_RE.match(l)
    if not m:
        return None, None, l, meta

    field = m.group("field")
    op = m.group("op").lower()
    val_raw = m.group("val").strip()
    if op == "in":
        val, list_name = resolve_list_value(val_raw, lists)
        if list_name:
            # May be a single list name or a comma-joined list of list refs.
            if "," in list_name:
                meta["lists"] = list_name.split(",")
            else:
                meta["list"] = list_name
        return field, op, val, meta

    # for other ops, keep raw scalar (strip surrounding quotes)
    return field, op, normalize_item(val_raw), meta

def load_rules_yaml(yaml_path: str) -> List[Dict[str, Any]]:
    # Falco rules files may be a single YAML document (list) or multiple documents.
    items: List[Dict[str, Any]] = []
    with open(yaml_path, "r") as f:
        for doc in yaml.safe_load_all(f):
            if not doc:
                continue
            if isinstance(doc, list):
                items.extend([x for x in doc if isinstance(x, dict)])
            elif isinstance(doc, dict):
                items.append(doc)
    return items


def index_macros_lists(items: List[Dict[str, Any]]) -> Tuple[Dict[str, str], Dict[str, List[Any]]]:
    macros: Dict[str, str] = {}
    lists: Dict[str, List[Any]] = {}
    for it in items:
        if "macro" in it and "condition" in it:
            name = str(it.get("macro"))
            cond = it.get("condition")
            if isinstance(cond, str):
                macros[name] = cond.strip()
        if "list" in it and "items" in it:
            name = str(it.get("list"))
            li = it.get("items")
            if isinstance(li, list):
                lists[name] = li
    return macros, lists


def iter_rules(items: List[Dict[str, Any]]) -> Iterable[Dict[str, Any]]:
    for it in items:
        if "rule" in it and "condition" in it:
            yield it


def extract_from_rules_yaml(yaml_path: str) -> Dict[str, Any]:
    items = load_rules_yaml(yaml_path)
    macros, lists = index_macros_lists(items)
    predicates: List[Dict[str, Any]] = []
    stats = {
        "rules_total": 0,
        "predicates_total": 0,
        "predicates_parsed": 0,
        "predicates_unknown": 0,
        "unknown_atoms_samples": [],
    }

    for rule in iter_rules(items):
        stats["rules_total"] += 1
        rule_name = rule.get("rule")
        cond = rule.get("condition")
        if not isinstance(cond, str) or not cond.strip():
            continue

        expanded = expand_macros_in_condition(cond, macros)
        atoms = parse_atoms(expanded)
        for atom in atoms:
            field, op, val, meta = classify_leaf(atom, lists)
            ok = field is not None and op is not None
            pred = {
                "id": len(predicates) + 1,
                "rule": rule_name,
                "text": atom,
                "field": field,
                "op": op,
                "val": val,
                "dpu_candidate": (op in OP_ELIGIBLE) if op else False,
            }
            if meta:
                pred["meta"] = meta
            predicates.append(pred)
            stats["predicates_total"] += 1
            if ok:
                stats["predicates_parsed"] += 1
            else:
                stats["predicates_unknown"] += 1
                if len(stats["unknown_atoms_samples"]) < 50:
                    stats["unknown_atoms_samples"].append(atom)

    grouped = group_by_field(predicates)
    stats["parsed_ratio"] = (
        (stats["predicates_parsed"] / stats["predicates_total"]) if stats["predicates_total"] else 0.0
    )
    return {
        "source": yaml_path,
        "stats": stats,
        "macros": {"count": len(macros)},
        "lists": {"count": len(lists)},
        "predicates": predicates,
        "by_field": grouped,
    }

def group_by_field(preds):
    d = defaultdict(list)
    for p in preds:
        key = p['field'] if p['field'] else '<unknown>'
        d[key].append(p)
    return d

def main():
    if len(sys.argv) < 2:
        print('Usage: extract_predicates.py rules/falco_rules.yaml', file=sys.stderr)
        sys.exit(1)
    out = extract_from_rules_yaml(sys.argv[1])
    print(json.dumps(out, indent=2, ensure_ascii=False))

if __name__ == '__main__':
    main()
