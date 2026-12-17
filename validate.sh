#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")"

set -a
source .env
set +a

python3 tests/validate_lab.py
