#!/usr/bin/env bash
set -euo pipefail

CH_CMD="docker exec motor-rcs-clickhouse clickhouse-client -u motor --password motor_password"

echo "=== Inserting 10,000,000 synthetic historical events into ClickHouse (10 batches x 1M) ==="
START_NS=$(date +%s%N)
for b in $(seq 0 9); do
  OFFSET=$((b * 1000000))
  $CH_CMD --query "
    INSERT INTO motor_rcs.message_events
      (message_id, campaign_id, client_id, msisdn_hash, channel, status, billing_type, button_label, latency_us, timestamp)
    SELECT
      concat('hist-', toString(number + ${OFFSET})),
      if(number % 2 = 0, 'camp-promo-01', 'camp-default'),
      if(number % 2 = 0, 'acme', 'default'),
      cityHash64(number % 500000),
      if(number % 5 = 0, 'SMS', 'RCS'),
      multiIf(number % 5 = 0, 'DELIVERED_SMS', number % 4 = 0, 'READ_RCS', 'DELIVERED_RCS'),
      if(number % 3 = 0, 'basic', 'single'),
      if(number % 10 = 0, 'Saiba mais', ''),
      toUInt32(150 + (number % 9500)),
      now() - toIntervalMinute(number % 1440)
    FROM numbers(1000000)
  "
  echo "  Batch $((b + 1))/10 inserted ($(((b + 1) * 1000000)) rows)"
done
END_NS=$(date +%s%N)
ELAPSED_MS=$(( (END_NS - START_NS) / 1000000 ))
echo "Total insert time for 10,000,000 events: ${ELAPSED_MS} ms"

echo "=== Verifying total rows in message_events ==="
$CH_CMD --query "SELECT count() FROM motor_rcs.message_events"

run_timed_query() {
  local label="$1"
  local sql="$2"
  # Warmup 1 call, then average 3 runs
  $CH_CMD --query "$sql" >/dev/null
  local total_ns=0
  local res=""
  for _ in 1 2 3; do
    local t0 t1
    t0=$(date +%s%N)
    res=$($CH_CMD --query "$sql" --format TabSeparatedWithNames)
    t1=$(date +%s%N)
    total_ns=$((total_ns + t1 - t0))
  done
  local ms
  ms=$(awk "BEGIN {printf \"%.2f\", ($total_ns / 3) / 1000000}")
  echo "--- $label (avg 3 runs: ${ms} ms) ---"
  echo "$res"
}

run_timed_query "Query 1: SummingMergeTree (channel/status)" \
  "SELECT channel, status, sum(event_count) AS total FROM motor_rcs.campaign_minute_counts WHERE campaign_id = 'camp-promo-01' GROUP BY channel, status ORDER BY total DESC"

run_timed_query "Query 2: HyperLogLog (uniqMerge)" \
  "SELECT channel, uniqMerge(unique_msisdns) AS unique_recipients FROM motor_rcs.campaign_minute_stats WHERE campaign_id = 'camp-promo-01' GROUP BY channel"

run_timed_query "Query 3: t-digest (p50, p95, p99, p99.9)" \
  "SELECT channel, quantilesTDigestWeightedMerge(0.5, 0.95, 0.99, 0.999)(latency_tdigest) AS percentiles_us FROM motor_rcs.campaign_minute_stats WHERE campaign_id = 'camp-promo-01' GROUP BY channel"
