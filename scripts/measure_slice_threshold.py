#!/usr/bin/env python3
"""
Benchmark single-thread vs multi-thread SCAP replay to choose a per-thread slice
length threshold where multi-threading pays off.
"""
import argparse
import subprocess
import sys
import time
from pathlib import Path


def run_once(binary, scap, rules, threads, limit):
    cmd = [
        str(binary),
        "--scap",
        str(scap),
        "--falco-rules",
        str(rules),
        "--scap-match",
        "--engine",
        "cpu",
        "--threads",
        str(threads),
        "--scap-limit",
        str(limit),
    ]
    start = time.perf_counter()
    proc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    elapsed = time.perf_counter() - start
    return proc.returncode, elapsed, proc.stderr.decode(errors="ignore")


def measure(binary, scap, rules, threads, limits, gain):
    rows = []
    for limit in limits:
        single_rc, single_time, single_err = run_once(binary, scap, rules, 1, limit)
        multi_rc, multi_time, multi_err = run_once(binary, scap, rules, threads, limit)
        row = {
            "limit": limit,
            "single_rc": single_rc,
            "multi_rc": multi_rc,
            "single_time": single_time,
            "multi_time": multi_time,
            "single_eps": (limit / single_time) if single_rc == 0 and single_time > 0 else 0.0,
            "multi_eps": (limit / multi_time) if multi_rc == 0 and multi_time > 0 else 0.0,
            "single_err": single_err.strip(),
            "multi_err": multi_err.strip(),
        }
        rows.append(row)
    recommendation = None
    for row in rows:
        if row["single_rc"] != 0 or row["multi_rc"] != 0:
            continue
        per_thread = row["limit"] / float(threads)
        if row["multi_eps"] > row["single_eps"] * (1.0 + gain):
            recommendation = int(per_thread)
            break
    return rows, recommendation


def parse_limits(text):
    try:
        parts = [int(x) for x in text.split(",") if x.strip()]
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid limit list: {text}") from exc
    if not parts:
        raise argparse.ArgumentTypeError("limit list cannot be empty")
    if any(x <= 0 for x in parts):
        raise argparse.ArgumentTypeError("all limits must be > 0")
    return parts


def main():
    repo_root = Path(__file__).resolve().parent.parent
    default_bin = repo_root / "build" / "falco_dpu_pipeline"
    parser = argparse.ArgumentParser(description="Measure per-thread slice threshold for multithreading")
    parser.add_argument("--scap", required=True, help="Path to SCAP capture")
    parser.add_argument("--falco-rules", dest="rules", required=True, help="Path to Falco YAML rules")
    parser.add_argument("--threads", type=int, default=4, help="Thread count for the multi-thread run (>1)")
    parser.add_argument("--limits", type=parse_limits,
                        default=parse_limits("5000,10000,20000,30000,40000,50000,80000"),
                        help="Comma-separated event limits used for sampling")
    parser.add_argument("--gain", type=float, default=0.15,
                        help="Relative throughput gain required to prefer multi-thread (e.g. 0.15 = 15%)")
    parser.add_argument("--binary", default=str(default_bin), help="Path to falco_dpu_pipeline (default: build/falco_dpu_pipeline)")
    args = parser.parse_args()

    if args.threads <= 1:
        print("--threads must be greater than 1", file=sys.stderr)
        sys.exit(1)

    binary = Path(args.binary)
    if not binary.exists():
        print(f"Executable not found: {binary}", file=sys.stderr)
        sys.exit(1)

    rows, recommendation = measure(binary, Path(args.scap), Path(args.rules), args.threads, args.limits, args.gain)

    print("Samples (event limit / eps single / eps multi / status):")
    for row in rows:
        status = "ok" if row["single_rc"] == 0 and row["multi_rc"] == 0 else "fail"
        print(f"  limit={row['limit']:>7} | single_eps={row['single_eps']:.1f} | multi_eps={row['multi_eps']:.1f} | {status}")
        if status != "ok":
            if row["single_rc"] != 0:
                print(f"    single error: {row['single_err']}")
            if row["multi_rc"] != 0:
                print(f"    multi  error: {row['multi_err']}")

    if recommendation is None:
        print("No clear multi-thread win found. Expand limits or check errors.")
        sys.exit(2)

    print(f"Recommended minimum per-thread slice length: ~{recommendation} events (gain threshold {args.gain*100:.0f}% used)")
    sys.exit(0)


if __name__ == "__main__":
    main()
