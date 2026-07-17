#!/usr/bin/env sh
set -eu
API_URL="${API_URL:-http://localhost:4000}"
API_KEY="${API_KEY:-demo-key}"
TYPE="${1:-bruteforce}"

curl -sS -X POST "$API_URL/api/test/generate" \
  -H 'content-type: application/json' \
  -d "{\"type\":\"$TYPE\"}" | sed 's/},{/},\n{/g'

echo
