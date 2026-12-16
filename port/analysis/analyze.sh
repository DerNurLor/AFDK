#!/bin/bash
set -eu
cd "$(dirname "$0")"
python metadata.py
tmp=$(mktemp -d)
"${GHIDRA_HOME:?}/support/analyzeHeadless" "$tmp" AFDK -import AFDK.exe -max-cpu 4 -scriptPath "$PWD" -preScript Seeds.java "$PWD" -postScript Atlas.java "$PWD" -deleteProject >analysis.log 2>&1
