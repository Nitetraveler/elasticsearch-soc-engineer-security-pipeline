#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")"

sha256sum -c --quiet evidence/public-artifacts.sha256

echo "PASS: Public artifact integrity"

python3 - <<'PY'
import json
from pathlib import Path

v = json.loads(
    Path("evidence/final-validation.json").read_text()
)

a = json.loads(
    Path("evidence/detection-alert-summary.json").read_text()
)

assert v["passed"] == 22
assert v["failed"] == 0
assert len(a) == 3
assert len({x["rule_id"] for x in a}) == 3
assert all(x["alert_count"] >= 1 for x in a)
assert all(
    x["execution_status"] in ("success", "succeeded")
    for x in a
)
assert len(list(Path("portfolio").glob("*.png"))) == 30

print("PASS: Final validation 22/22")
print("PASS: Three independent detection rules")
print("PASS: Thirty portfolio graphics")
print("PUBLIC VERIFICATION PASSED")
PY
