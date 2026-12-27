-- ClickHouse OLAP Schema: Fact Table + Incremental Materialized Views (HLL + t-digest)
-- Uses MergeTree() for immutable append-only transition events and bounded TTL retention
-- across all 4 tables for predictable disk usage on constrained hosts.

CREATE DATABASE IF NOT EXISTS motor_rcs;

CREATE TABLE IF NOT EXISTS motor_rcs.message_events
(
    message_id   String,
    campaign_id  LowCardinality(String),
    client_id    LowCardinality(String),
    msisdn_hash  UInt64,
    channel      LowCardinality(String),
    status       LowCardinality(String),
    billing_type LowCardinality(String) DEFAULT 'single',
    button_label String DEFAULT '',
    latency_us   UInt32,
    timestamp    DateTime64(3, 'UTC')
)
ENGINE = MergeTree()
PARTITION BY toYYYYMMDD(timestamp)
ORDER BY (campaign_id, timestamp, message_id, status)
TTL toDateTime(timestamp) + INTERVAL 30 DAY DELETE
SETTINGS index_granularity = 8192;

ALTER TABLE motor_rcs.message_events
    ADD COLUMN IF NOT EXISTS billing_type LowCardinality(String) DEFAULT 'single';

ALTER TABLE motor_rcs.message_events
    ADD COLUMN IF NOT EXISTS button_label String DEFAULT '';

-- 1) SummingMergeTree for instant counts by (campaign_id, minute, channel, status)
CREATE TABLE IF NOT EXISTS motor_rcs.campaign_minute_counts
(
    campaign_id LowCardinality(String),
    minute      DateTime('UTC'),
    channel     LowCardinality(String),
    status      LowCardinality(String),
    event_count UInt64
)
ENGINE = SummingMergeTree()
PARTITION BY toYYYYMMDD(minute)
ORDER BY (campaign_id, minute, channel, status)
TTL minute + INTERVAL 90 DAY DELETE;

CREATE MATERIALIZED VIEW IF NOT EXISTS motor_rcs.mv_campaign_minute_counts
TO motor_rcs.campaign_minute_counts
AS
SELECT
    campaign_id,
    toStartOfMinute(timestamp) AS minute,
    channel,
    status,
    toUInt64(1) AS event_count
FROM motor_rcs.message_events;

-- 2) AggregatingMergeTree with HyperLogLog (uniq) and t-digest (quantilesTDigestWeighted)
CREATE TABLE IF NOT EXISTS motor_rcs.campaign_minute_stats
(
    campaign_id     LowCardinality(String),
    minute          DateTime('UTC'),
    channel         LowCardinality(String),
    status          LowCardinality(String),
    unique_msisdns  AggregateFunction(uniq, UInt64),
    latency_tdigest AggregateFunction(quantilesTDigestWeighted(0.5, 0.95, 0.99, 0.999), UInt32, UInt64)
)
ENGINE = AggregatingMergeTree()
PARTITION BY toYYYYMMDD(minute)
ORDER BY (campaign_id, minute, channel, status)
TTL minute + INTERVAL 90 DAY DELETE;

CREATE MATERIALIZED VIEW IF NOT EXISTS motor_rcs.mv_campaign_minute_stats
TO motor_rcs.campaign_minute_stats
AS
SELECT
    campaign_id,
    toStartOfMinute(timestamp) AS minute,
    channel,
    status,
    uniqState(msisdn_hash) AS unique_msisdns,
    quantilesTDigestWeightedState(0.5, 0.95, 0.99, 0.999)(latency_us, toUInt64(1)) AS latency_tdigest
FROM motor_rcs.message_events
GROUP BY
    campaign_id,
    minute,
    channel,
    status;

-- 3) SummingMergeTree for hourly billing rollups by (client_id, hour, channel, status, billing_type)
CREATE TABLE IF NOT EXISTS motor_rcs.hourly_billing_rollup
(
    client_id    LowCardinality(String),
    hour         DateTime('UTC'),
    channel      LowCardinality(String),
    status       LowCardinality(String),
    billing_type LowCardinality(String),
    event_count  UInt64
)
ENGINE = SummingMergeTree()
PARTITION BY toYYYYMMDD(hour)
ORDER BY (client_id, hour, channel, status, billing_type)
TTL hour + INTERVAL 365 DAY DELETE;

CREATE MATERIALIZED VIEW IF NOT EXISTS motor_rcs.mv_hourly_billing_rollup
TO motor_rcs.hourly_billing_rollup
AS
SELECT
    client_id,
    toStartOfHour(timestamp) AS hour,
    channel,
    status,
    billing_type,
    toUInt64(1) AS event_count
FROM motor_rcs.message_events;
