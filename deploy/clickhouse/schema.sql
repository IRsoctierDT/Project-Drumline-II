-- Project Drumline II — Persistent ClickHouse 24/7 Telemetry & Detection Schema
CREATE DATABASE IF NOT EXISTS drumline;

CREATE TABLE IF NOT EXISTS drumline.security_events
(
    event_id        String,
    ingested_at_utc DateTime64(3, 'UTC') DEFAULT now64(3),
    source          LowCardinality(String),
    host            LowCardinality(String),
    src_ip          IPv4,
    dest_ip         IPv4,
    severity        LowCardinality(String),
    kill_chain_phase LowCardinality(String),
    mitre_id        LowCardinality(String),
    rule_id         LowCardinality(String),
    rule_engine     LowCardinality(String),
    dns_entropy     Float32 DEFAULT 0.0,
    bytes_out       UInt64 DEFAULT 0,
    raw             String
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(ingested_at_utc)
ORDER BY (severity, mitre_id, ingested_at_utc, src_ip)
TTL toDateTime(ingested_at_utc) + INTERVAL 365 DAY
SETTINGS index_granularity = 8192;

-- Real-time 1-minute rollup for SOC alert velocity dashboards
CREATE MATERIALIZED VIEW IF NOT EXISTS drumline.mv_alert_velocity_1m
ENGINE = SummingMergeTree
PARTITION BY toYYYYMM(bucket_minute)
ORDER BY (bucket_minute, severity, mitre_id)
AS SELECT
    toStartOfMinute(ingested_at_utc) AS bucket_minute,
    severity,
    mitre_id,
    count() AS event_count,
    sum(bytes_out) AS total_bytes_out,
    max(dns_entropy) AS peak_dns_entropy
FROM drumline.security_events
GROUP BY bucket_minute, severity, mitre_id;
