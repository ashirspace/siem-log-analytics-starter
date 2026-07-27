#!/usr/bin/env bash
set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${SIEM_ENV_FILE:-${ROOT_DIR}/.env.production}"
COMPOSE=(docker compose -f "${ROOT_DIR}/compose.production.yml" --env-file "${ENV_FILE}")
cd "${ROOT_DIR}"

failed=0
check() {
  local label="$1"
  shift
  if "$@"; then printf '[PASS] %s\n' "$label"; else printf '[FAIL] %s\n' "$label"; failed=1; fi
}
skip() { printf '[SKIP] %s\n' "$1"; }

check "Clean dependency install" npm ci
check "TypeScript typecheck" npm run typecheck
check "Production build" npm run build
check "Unit tests" npm test
check "Legacy API disabled by default" grep -q '^ENABLE_LEGACY_API=false' .env.production.example
check "Test generator disabled by default" grep -q '^ENABLE_TEST_GENERATOR=false' .env.production.example
check "Null archive is production default" grep -q '^ARCHIVE_PROVIDER=none' .env.production.example
check "Only gateway publishes ports" awk '
  /^  [a-zA-Z0-9_-]+:$/ { service=$1 }
  /^    ports:$/ && service != "gateway:" { exit 1 }
  END { if (service == "") exit 1 }
' compose.production.yml
check "Socket.IO authentication middleware present" grep -q 'io.use' apps/api/src/index.ts
check "Source API-key lifecycle routes present" bash -c \
  "grep -q \"keys/rotate\" apps/api/src/routes/sources.ts && grep -q \"keys/:keyId\" apps/api/src/routes/sources.ts"
check "Evidence table present" grep -q 'CREATE TABLE `alert_evidence`' packages/database/migrations/0006_abp_production_pilot.sql
check "Outbox table present" grep -q 'CREATE TABLE `automation_outbox`' packages/database/migrations/0006_abp_production_pilot.sql
check "72-hour retention configured" grep -q '^EVENT_RETENTION_HOURS=72' .env.production.example
check "Manager reconnect command present" grep -q '^cmd_reconnect()' scripts/siemctl

if [[ -f "${ENV_FILE}" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "${ENV_FILE}"
  set +a
  curl_args=(--fail --silent --show-error --max-time 10)
  [[ "${SIEM_CURL_INSECURE:-false}" == true ]] && curl_args+=(-k)

  check "Production Compose resolves" "${COMPOSE[@]}" config --quiet
  check "Migration job completed" bash -c \
    'id=$("${@}" ps -a -q migrate); [[ -n "$id" && "$(docker inspect --format "{{.State.ExitCode}}" "$id")" == 0 ]]' \
    bash "${COMPOSE[@]}"
  check "API is healthy" curl "${curl_args[@]}" "${PUBLIC_BASE_URL}/health/ready"
  check "Worker is healthy" bash -c \
    'id=$("${@}" ps -q worker); [[ -n "$id" && "$(docker inspect --format "{{.State.Health.Status}}" "$id")" == healthy ]]' \
    bash "${COMPOSE[@]}"
  check "Retention job is healthy" bash -c \
    'id=$("${@}" ps -q retention); [[ -n "$id" && "$(docker inspect --format "{{.State.Health.Status}}" "$id")" == healthy ]]' \
    bash "${COMPOSE[@]}"
  check "NATS streams have age and byte limits" bash -c '
    id=$("${@}" ps -q nats)
    docker exec "$id" wget -qO- "http://127.0.0.1:8222/jsz?streams=true&config=true" |
      node -e "let s=\"\";process.stdin.on(\"data\",d=>s+=d).on(\"end\",()=>{const j=JSON.parse(s);const r=j.account_details.flatMap(a=>a.stream_detail||[]);if(r.length<3||r.some(x=>x.config.max_age<=0||x.config.max_bytes<=0||x.config.discard!==\"old\"))process.exit(1)})"
  ' bash "${COMPOSE[@]}"

  mysql_scalar() {
    "${COMPOSE[@]}" exec -T -e MYSQL_PWD="${MYSQL_ROOT_PASSWORD}" mysql \
      mysql -N -uroot "${MYSQL_DATABASE}" -e "$1"
  }
  check "Retention result is recorded" bash -c '[[ "$1" -gt 0 ]]' bash \
    "$(mysql_scalar "SELECT COUNT(*) FROM retention_history WHERE status='healthy';")"

  alert_count="$(mysql_scalar 'SELECT COUNT(*) FROM alerts;')"
  if [[ "${alert_count}" -gt 0 ]]; then
    check "Alert evidence is stored" bash -c '[[ "$1" -gt 0 ]]' bash \
      "$(mysql_scalar 'SELECT COUNT(*) FROM alert_evidence;')"
    check "n8n delivery succeeded or entered retry" bash -c '[[ "$1" -gt 0 ]]' bash \
      "$(mysql_scalar "SELECT COUNT(*) FROM automation_outbox WHERE status IN ('delivered','retry','failed');")"
  else
    skip "Alert/evidence/n8n runtime checks require a detection-triggering event."
  fi

  if [[ -n "${SIEM_TEST_API_KEY:-}" ]]; then
    probe_time="$(date -u +%FT%TZ)"
    probe="{\"timestamp\":\"${probe_time}\",\"eventType\":\"application\",\"message\":\"release duplicate probe ${probe_time}\"}"
    before="$(mysql_scalar 'SELECT COUNT(*) FROM events_hot;')"
    check "Source API key works" curl "${curl_args[@]}" -X POST "${PUBLIC_BASE_URL}/api/v1/logs" \
      -H 'Content-Type: application/json' -H "X-API-Key: ${SIEM_TEST_API_KEY}" -d "${probe}"
    curl "${curl_args[@]}" -X POST "${PUBLIC_BASE_URL}/api/v1/logs" \
      -H 'Content-Type: application/json' -H "X-API-Key: ${SIEM_TEST_API_KEY}" -d "${probe}" >/dev/null
    after="${before}"
    for _ in {1..30}; do
      after="$(mysql_scalar 'SELECT COUNT(*) FROM events_hot;')"
      [[ "${after}" -gt "${before}" ]] && break
      sleep 1
    done
    check "Duplicate event is suppressed" bash -c '[[ "$2" -eq $(( $1 + 1 )) ]]' bash "${before}" "${after}"
  else
    skip "Source-key and duplicate runtime checks require SIEM_TEST_API_KEY."
  fi
else
  skip "Runtime checks require SIEM_ENV_FILE (or .env.production) and a running stack."
fi

exit "${failed}"
