#!/usr/bin/env python3
"""
Project Drumline II — Continuous 24/7 Streaming Telemetry Consumer
Reads normalized NDJSON events from Kafka (if kafka-python is installed) or
stdin/Vector HTTP pipe, evaluates Sigma + YARA + built-in rules in real time,
and persists alerts to OpenSearch and ClickHouse HTTP endpoints.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List

from log_analyzer import (
    analyze_lines,
    load_builtin_rules,
    load_sigma_directory,
    load_yara_directory,
)


def push_to_opensearch(events: List[Dict[str, Any]], opensearch_url: str, index_prefix: str) -> None:
    if not events or not opensearch_url:
        return
    day_suffix = datetime.now(timezone.utc).strftime("%Y.%m.%d")
    index_name = f"{index_prefix}-{day_suffix}"
    bulk_lines: List[str] = []
    for ev in events:
        bulk_lines.append(json.dumps({"index": {"_index": index_name}}))
        bulk_lines.append(json.dumps(ev))
    payload = ("\n".join(bulk_lines) + "\n").encode("utf-8")
    req = urllib.request.Request(
        f"{opensearch_url.rstrip('/')}/_bulk",
        data=payload,
        headers={"Content-Type": "application/x-ndjson"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=6.0):
        pass


def push_to_clickhouse(events: List[Dict[str, Any]], clickhouse_url: str, database: str) -> None:
    if not events or not clickhouse_url:
        return
    ndjson = "\n".join(json.dumps(ev) for ev in events).encode("utf-8")
    query = f"INSERT INTO {database}.security_events FORMAT JSONEachRow"
    url = f"{clickhouse_url.rstrip('/')}/?query={urllib.request.quote(query)}"
    req = urllib.request.Request(url, data=ndjson, headers={"Content-Type": "application/x-ndjson"}, method="POST")
    with urllib.request.urlopen(req, timeout=6.0):
        pass


def iter_stdin_lines() -> Iterable[str]:
    for line in sys.stdin:
        stripped = line.strip()
        if stripped:
            yield stripped


def iter_kafka_messages(bootstrap_servers: str, topic: str, group_id: str) -> Iterable[str]:
    from kafka import KafkaConsumer  # type: ignore

    consumer = KafkaConsumer(
        topic,
        bootstrap_servers=[s.strip() for s in bootstrap_servers.split(",") if s.strip()],
        group_id=group_id,
        auto_offset_reset="latest",
        value_deserializer=lambda v: v.decode("utf-8", errors="replace"),
    )
    for msg in consumer:
        if msg.value:
            yield msg.value


def main() -> None:
    parser = argparse.ArgumentParser(description="Drumline II — 24/7 Kafka/Vector Stream Consumer")
    parser.add_argument("--mode", choices=["stdin", "kafka"], default="stdin", help="Telemetry input source")
    parser.add_argument("--bootstrap", default=os.environ.get("KAFKA_BOOTSTRAP_SERVERS", "kafka:9092"))
    parser.add_argument("--topic", default=os.environ.get("KAFKA_TELEMETRY_TOPIC", "drumline.telemetry.raw"))
    parser.add_argument("--group-id", default="drumline-soc-evaluator")
    parser.add_argument("--sigma-dir", type=Path, default=Path("rules/sigma"))
    parser.add_argument("--yara-dir", type=Path, default=Path("rules/yara"))
    parser.add_argument("--sink", choices=["stdout", "opensearch", "clickhouse", "all"], default="stdout")
    args = parser.parse_args()

    rules = load_builtin_rules() + load_sigma_directory(args.sigma_dir) + load_yara_directory(args.yara_dir)
    stream = iter_kafka_messages(args.bootstrap, args.topic, args.group_id) if args.mode == "kafka" else iter_stdin_lines()

    opensearch_url = os.environ.get("OPENSEARCH_URL", "")
    opensearch_prefix = os.environ.get("OPENSEARCH_INDEX_PREFIX", "drumline-events")
    clickhouse_url = os.environ.get("CLICKHOUSE_URL", "")
    clickhouse_db = os.environ.get("CLICKHOUSE_DATABASE", "drumline")

    for raw_record in stream:
        result = analyze_lines([raw_record], rules)
        detections = result["detections"]
        if not detections:
            continue
        if args.sink in {"stdout", "all"}:
            print(json.dumps(detections[0]), flush=True)
        if args.sink in {"opensearch", "all"}:
            push_to_opensearch(detections, opensearch_url, opensearch_prefix)
        if args.sink in {"clickhouse", "all"}:
            push_to_clickhouse(detections, clickhouse_url, clickhouse_db)


if __name__ == "__main__":
    main()
