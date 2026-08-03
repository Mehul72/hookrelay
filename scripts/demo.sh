#!/usr/bin/env bash
set -euo pipefail

root_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root_dir"

make up >/dev/null
set -a
. ./.env
set +a

api=http://localhost:8080
receiver=http://localhost:9000
db_url=postgres://hookrelay:hookrelay@localhost:5432/hookrelay?sslmode=disable
api_key=$(HOOKRELAY_DATABASE_URL="$db_url" go run ./cmd/seed -quiet -name "demo-$(date +%s)")
auth="Authorization: Bearer $api_key"
secret=dev-receiver-secret-change-me

curl -fsS -X POST "$receiver/reset" >/dev/null
curl -fsS -X POST "$receiver/behaviour" -H 'Content-Type: application/json' \
  --data '{"mode":"fail_first_n","fail_first_n":1}' >/dev/null

endpoint=$(curl -fsS -X POST "$api/v1/endpoints" -H "$auth" -H 'Content-Type: application/json' \
  --data "{\"url\":\"http://mock-receiver:9000/webhook\",\"description\":\"demo receiver\",\"signing_secret\":\"$secret\",\"max_attempts\":3,\"max_retry_seconds\":30}")
endpoint_id=$(printf '%s' "$endpoint" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p')
test -n "$endpoint_id"
echo "Registered endpoint through the API: $endpoint_id"

event=$(curl -fsS -X POST "$api/v1/events" -H "$auth" -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: demo-retry' \
  --data "{\"endpoint_id\":\"$endpoint_id\",\"event_type\":\"demo.retry\",\"payload\":{\"message\":\"fails once, then succeeds\"}}")
delivery_id=$(printf '%s' "$event" | sed -n 's/.*"delivery_id":"\([^"]*\)".*/\1/p')
echo "Submitted retry demonstration: $delivery_id"

for _ in $(seq 1 40); do
  state=$(curl -fsS "$api/v1/deliveries/$delivery_id" -H "$auth" | sed -n 's/.*"state":"\([^"]*\)".*/\1/p')
  [ "$state" = succeeded ] && break
  sleep 0.5
done
[ "$state" = succeeded ] || { echo "retry demo ended in $state" >&2; exit 1; }
echo "Temporary failure retried successfully."

curl -fsS -X POST "$receiver/behaviour" -H 'Content-Type: application/json' \
  --data '{"mode":"always_500"}' >/dev/null
dead_event=$(curl -fsS -X POST "$api/v1/events" -H "$auth" -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: demo-dead-letter' \
  --data "{\"endpoint_id\":\"$endpoint_id\",\"event_type\":\"demo.dead_letter\",\"payload\":{\"message\":\"permanent outage\"}}")
dead_id=$(printf '%s' "$dead_event" | sed -n 's/.*"delivery_id":"\([^"]*\)".*/\1/p')
for _ in $(seq 1 80); do
  state=$(curl -fsS "$api/v1/deliveries/$dead_id" -H "$auth" | sed -n 's/.*"state":"\([^"]*\)".*/\1/p')
  [ "$state" = dead_letter ] && break
  sleep 0.5
done
[ "$state" = dead_letter ] || { echo "dead-letter demo ended in $state" >&2; exit 1; }
echo "Permanent failure reached dead_letter: $dead_id"

curl -fsS -X POST "$receiver/behaviour" -H 'Content-Type: application/json' --data '{"mode":"ok"}' >/dev/null
replay=$(curl -fsS -X POST "$api/v1/dead-letters/$dead_id/replay" -H "$auth" -H 'Content-Type: application/json' \
  --data '{"reason":"demo receiver recovered"}')
replay_id=$(printf '%s' "$replay" | sed -n 's/.*"delivery":{"id":"\([^"]*\)".*/\1/p')
test -n "$replay_id"
for _ in $(seq 1 40); do
  state=$(curl -fsS "$api/v1/deliveries/$replay_id" -H "$auth" | sed -n 's/.*"state":"\([^"]*\)".*/\1/p')
  [ "$state" = succeeded ] && break
  sleep 0.5
done
[ "$state" = succeeded ] || { echo "replay ended in $state" >&2; exit 1; }

echo "Replay succeeded as new delivery: $replay_id"
echo "Receiver report: $(curl -fsS "$receiver/report")"
echo "Metrics: $api/metrics"
