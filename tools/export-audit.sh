#!/bin/bash
set -euo pipefail
umask 077

cd "$(dirname "$0")/.."

TEMP=$(mktemp)
trap 'rm -f "$TEMP"' EXIT

for KEY in exec_track sudoers_change
do
    sudo ausearch -k "$KEY" --raw >> "$TEMP"
done

python3 - "$TEMP" <<'PY'
import sys
from pathlib import Path

source = Path(sys.argv[1])
target = Path("victim/log/audit/audit.log")

target.touch(exist_ok=True)

existing = set(
    target.read_text().splitlines()
)

added = 0

with target.open("a") as output:
    for line in source.read_text().splitlines():
        if not line.startswith("type="):
            continue

        if line not in existing:
            output.write(line + "\n")
            existing.add(line)
            added += 1

print(f"New audit records appended: {added}")
print(f"Total unique audit records: {len(existing)}")
PY
