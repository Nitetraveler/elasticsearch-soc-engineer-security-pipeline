#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")"

exec ./tools/create-detection-rule.sh \
    rules/task8-sudoers-change.json
