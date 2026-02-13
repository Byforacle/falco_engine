#!/usr/bin/env python3
"""Split a tagged rxpc input (tagged.txt) into multiple smaller inputs.

Why: rxpc may fail on the full tagged ruleset during the initial analysis stage
with "Not enough resources available on RXP" even if individual rules/fields
compile fine. Pre-splitting the input lets rxpc analyze/compile subsets.

The tagged format is expected to have lines like:
  <rule_id>, /^f22\x1e.../s

We split by tag (f0..fN) or into N groups of tags.
"""

from __future__ import annotations

import argparse
import os
import re
from collections import defaultdict

TAG_RE = re.compile(r"^\s*(\d+)\s*,\s*/\^((?:f\d+))\\x1e")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser()
    p.add_argument(
        "--in",
        dest="inp",
        default="regex_rules/autogen/tagged.txt",
        help="Input tagged rxpc file (default: regex_rules/autogen/tagged.txt)",
    )
    p.add_argument(
        "--out-dir",
        default="regex_rules/autogen/tagged_shards",
        help="Output directory (default: regex_rules/autogen/tagged_shards)",
    )
    p.add_argument(
        "--mode",
        choices=["by-tag", "by-tag-groups"],
        default="by-tag-groups",
        help="Split strategy: per-tag files or group tags into N files (default: by-tag-groups)",
    )
    p.add_argument(
        "--groups",
        type=int,
        default=3,
        help="Number of groups when --mode=by-tag-groups (default: 3)",
    )
    p.add_argument(
        "--pin-tags",
        default="f25,f22",
        help="Comma-separated tags to keep alone (default: f25,f22)",
    )
    return p.parse_args()


def load_lines(path: str) -> tuple[list[str], list[str]]:
    header: list[str] = []
    body: list[str] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith("#") or not line.strip():
                header.append(line)
            else:
                body.append(line)
    return header, body


def extract_tag(line: str) -> str:
    m = TAG_RE.match(line)
    if not m:
        raise SystemExit(f"Cannot parse tagged rule line: {line.strip()[:120]}")
    return m.group(2)


def weight(line: str) -> int:
    # crude proxy for compilation complexity: line length
    return len(line)


def main() -> None:
    args = parse_args()
    header, body = load_lines(args.inp)

    by_tag: dict[str, list[str]] = defaultdict(list)
    tag_weight: dict[str, int] = defaultdict(int)

    for line in body:
        t = extract_tag(line)
        by_tag[t].append(line)
        tag_weight[t] += weight(line)

    tags = sorted(by_tag.keys(), key=lambda t: int(t[1:]))
    pin_tags = [t.strip() for t in args.pin_tags.split(",") if t.strip()]

    os.makedirs(args.out_dir, exist_ok=True)

    if args.mode == "by-tag":
        for t in tags:
            out = os.path.join(args.out_dir, f"tagged_{t}.txt")
            with open(out, "w", encoding="utf-8") as f:
                f.writelines(header)
                f.write(f"# shard_tags: {t}\n")
                f.writelines(by_tag[t])
        print(f"wrote_shards={len(tags)} out_dir={args.out_dir}")
        return

    if args.groups <= 0:
        raise SystemExit("--groups must be > 0")

    # Greedy bin packing of tags into groups by total line-length weight.
    groups: list[list[str]] = [[] for _ in range(args.groups)]
    group_w: list[int] = [0 for _ in range(args.groups)]

    pinned = [t for t in pin_tags if t in by_tag]
    remaining = [t for t in tags if t not in pinned]

    # First place pinned tags into distinct groups (if possible).
    for i, t in enumerate(pinned):
        idx = i % args.groups
        groups[idx].append(t)
        group_w[idx] += tag_weight[t]

    # Then place remaining tags largest-first.
    remaining.sort(key=lambda t: tag_weight[t], reverse=True)
    for t in remaining:
        idx = min(range(args.groups), key=lambda i: group_w[i])
        groups[idx].append(t)
        group_w[idx] += tag_weight[t]

    shard_paths: list[str] = []
    for i, g in enumerate(groups):
        g_sorted = sorted(g, key=lambda t: int(t[1:]))
        out = os.path.join(args.out_dir, f"tagged_shard{i}.txt")
        with open(out, "w", encoding="utf-8") as f:
            f.writelines(header)
            f.write(f"# shard_tags: {','.join(g_sorted)}\n")
            for t in g_sorted:
                f.writelines(by_tag[t])
        shard_paths.append(out)

    print("wrote_shards=" + str(len(shard_paths)))
    for p in shard_paths:
        print(p)


if __name__ == "__main__":
    main()
