#!/usr/bin/env bash
set -e
if [ $# -ne 2 ]; then
  echo "Usage: $0 <input_rules.txt> <output.rof2>"
  exit 1
fi
IN="$1"
OUT="$2"
mkdir -p regex_rules
# Replace 'rxpc' with your actual DOCA regex compiler binary.
rxpc -V bf2 -s -f "$IN" -p 0.01 -o "regex_rules/$OUT"
echo "Compiled $IN -> regex_rules/$OUT"