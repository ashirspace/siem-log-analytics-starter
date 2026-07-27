#!/usr/bin/env bash
set -Eeuo pipefail

: "${SIEM_ENDPOINT:?Set SIEM_ENDPOINT, for example https://siem.company.internal/api/v1/logs}"
: "${SIEM_API_KEY:?Set SIEM_API_KEY to the one-time key from the Sources page}"

payload="$(printf '{"timestamp":"%s","message":"ABP SIEM connection test","eventType":"connection_test"}' "$(date -u +%FT%TZ)")"
curl --fail --silent --show-error --config - <<EOF
url = "${SIEM_ENDPOINT}"
request = "POST"
header = "Content-Type: application/json"
header = "X-API-Key: ${SIEM_API_KEY}"
data = "${payload//\"/\\\"}"
EOF
