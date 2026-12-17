#!/bin/bash
set -euo pipefail
umask 077

cd "$(dirname "$0")/.."
source .env

KB=http://127.0.0.1:5601
FILE="${1:?Rule definition required}"

RULE_ID=$(jq -er '.rule_id' "$FILE")
OUTPUT="private/raw-evidence/${RULE_ID}-creation.json"

HTTP=$(curl -sS --max-time 120 \
    -u "elastic:$ELASTIC_PASSWORD" \
    --get "$KB/api/detection_engine/rules" \
    --data-urlencode "rule_id=$RULE_ID" \
    -H 'kbn-xsrf: true' \
    -o "$OUTPUT" \
    -w '%{http_code}')

if [ "$HTTP" = 404 ]; then
    HTTP=$(curl -sS --max-time 120 \
        -u "elastic:$ELASTIC_PASSWORD" \
        -X POST "$KB/api/detection_engine/rules" \
        -H 'kbn-xsrf: true' \
        -H 'Content-Type: application/json' \
        --data-binary "@$FILE" \
        -o "$OUTPUT" \
        -w '%{http_code}')
fi

if [[ "$HTTP" != 2* ]]; then
    cat "$OUTPUT" >&2
    echo "STOP: Rule API returned HTTP $HTTP" >&2
    exit 1
fi

jq -e --slurpfile expected "$FILE" '
    . as $actual |
    $expected[0] as $wanted |
    all(
        [
            "rule_id",
            "type",
            "language",
            "severity",
            "risk_score",
            "interval",
            "from",
            "enabled",
            "index",
            "query"
        ][];
        $actual[.] == $wanted[.]
    )
    and
    (
        if $wanted.type == "threshold" then
            $actual.threshold.field == $wanted.threshold.field
            and
            $actual.threshold.value == $wanted.threshold.value
        else
            true
        end
    )
' "$OUTPUT" >/dev/null

jq '{
    id,
    rule_id,
    name,
    type,
    language,
    enabled,
    severity,
    risk_score,
    interval,
    from,
    threshold
}' "$OUTPUT"
