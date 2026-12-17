#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")"
source .env

jq -Rs '{query:.}' queries/task6-privesc.eql \
    | curl --fail-with-body -sS \
        --max-time 90 \
        -u "elastic:$ELASTIC_PASSWORD" \
        "http://127.0.0.1:9200/soc-logs-*/_eql/search" \
        -H 'Content-Type: application/json' \
        --data-binary @-
