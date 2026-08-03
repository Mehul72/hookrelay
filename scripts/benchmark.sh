#!/usr/bin/env bash
set -euo pipefail
root_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd); cd "$root_dir"
make up >/dev/null
set -a; . ./.env; set +a
api=http://localhost:8080; receiver=http://localhost:9000
db_url=postgres://hookrelay:hookrelay@localhost:5432/hookrelay?sslmode=disable
key=$(HOOKRELAY_DATABASE_URL="$db_url" go run ./cmd/seed -quiet -name "benchmark-$(date +%s)")
auth="Authorization: Bearer $key"; secret=dev-receiver-secret-change-me
endpoint_json=$(curl -fsS -X POST "$api/v1/endpoints" -H "$auth" -H 'Content-Type: application/json' --data "{\"url\":\"http://mock-receiver:9000/webhook\",\"signing_secret\":\"$secret\",\"rate_limit_per_sec\":1000,\"rate_limit_burst\":2000,\"max_attempts\":3,\"max_retry_seconds\":60}")
endpoint=$(printf '%s' "$endpoint_json" | sed -n 's/.*"id":"\([^"]*\)".*/\1/p'); test -n "$endpoint"
stamp=$(date -u +%Y%m%dT%H%M%SZ); result_dir="benchmarks/results/$stamp"; mkdir -p "$result_dir"
docker info --format '{{json .}}' > "$result_dir/machine-docker.json"
{ uname -a; sysctl -n machdep.cpu.brand_string 2>/dev/null || true; sysctl -n hw.memsize 2>/dev/null || true; } > "$result_dir/machine.txt"
run_profile() { local profile=$1 events=$2 wait=$3; shift 3; curl -fsS -X POST "$receiver/reset" >/dev/null; go run ./benchmarks/load -key "$key" -endpoint "$endpoint" -profile "$profile" -events "$events" -concurrency 32 -wait="$wait" "$@"; }

# Warm-up is deliberately excluded from raw results.
curl -fsS -X POST "$receiver/behaviour" -H 'Content-Type: application/json' --data '{"mode":"ok"}' >/dev/null
run_profile warmup 20 true >/dev/null

docker compose stop outbox-publisher delivery-worker >/dev/null
for i in 1 2 3; do run_profile ingestion-only 200 false > "$result_dir/ingestion-only-$i.json"; done
docker compose start outbox-publisher delivery-worker >/dev/null; sleep 3
for _ in $(seq 1 120); do
  pending=$(docker exec hookrelay-postgres-1 psql -U hookrelay -d hookrelay -Atc "SELECT count(*) FROM deliveries WHERE endpoint_id='$endpoint' AND state IN ('queued','delivering','retry_scheduled')")
  [ "$pending" = 0 ] && break
  sleep 0.5
done

curl -fsS -X POST "$receiver/behaviour" -H 'Content-Type: application/json' --data '{"mode":"ok"}' >/dev/null
for i in 1 2 3; do run_profile success-e2e 100 true > "$result_dir/success-e2e-$i.json"; done

curl -fsS -X POST "$receiver/behaviour" -H 'Content-Type: application/json' --data '{"mode":"always_500"}' >/dev/null
for i in 1 2 3; do run_profile destination-failure 30 true > "$result_dir/destination-failure-$i.json"; done

curl -fsS -X POST "$receiver/behaviour" -H 'Content-Type: application/json' --data '{"mode":"ok"}' >/dev/null
for i in 1 2 3; do
  docker compose stop delivery-worker >/dev/null
  run_profile recovery 50 false > "$result_dir/recovery-ingest-$i.json"
  start_ms=$(($(date +%s)*1000)); docker compose start delivery-worker >/dev/null
  run_profile recovery-drain 1 true -recovery-start-ms "$start_ms" > "$result_dir/recovery-$i.json"
done

go run ./benchmarks/report "$result_dir" > "$result_dir/report.md"
ln -sfn "$stamp" benchmarks/results/latest
echo "Benchmark results: $result_dir/report.md"
