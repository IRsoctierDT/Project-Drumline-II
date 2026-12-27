#!/usr/bin/env python3
"""
Project Drumline II — Asynchronous Threat Intelligence IOC Enrichment Engine
Queries VirusTotal, AbuseIPDB, GreyNoise, and MISP concurrently with local
SQLite TTL caching to score external IP addresses and domains during triage.

Security:
  - Reads credentials exclusively from environment variables (never hardcoded).
  - Strictly validates IPv4 / domain syntax and blocks private/loopback/link-local IPs.
  - Runs with Python 3.9+ stdlib only (asyncio + urllib.request + sqlite3).
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import os
import re
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$", re.IGNORECASE)
DEFAULT_CACHE_PATH = Path(".cache/drumline_ioc_cache.sqlite")
DEFAULT_TTL_SECONDS = 3600


def classify_public_ioc(indicator: str) -> Optional[str]:
    """Return 'ip' or 'domain' if valid and externally routable, else None."""
    val = indicator.strip().lower()
    try:
        addr = ipaddress.ip_address(val)
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast:
            return None
        return "ip"
    except ValueError:
        pass

    if DOMAIN_RE.match(val) and not val.endswith(".local") and not val.endswith(".internal"):
        return "domain"
    return None


class LocalIocCache:
    """Lightweight SQLite TTL cache for avoiding redundant threat intel quota burn."""

    def __init__(self, db_path: Path = DEFAULT_CACHE_PATH, ttl_seconds: int = DEFAULT_TTL_SECONDS) -> None:
        self.db_path = db_path
        self.ttl_seconds = ttl_seconds
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ioc_cache (
                    indicator TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    cached_at REAL NOT NULL
                )
                """
            )

    def get(self, indicator: str) -> Optional[Dict[str, Any]]:
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT payload_json, cached_at FROM ioc_cache WHERE indicator = ?",
                (indicator,),
            ).fetchone()
        if not row:
            return None
        payload_json, cached_at = row
        if time.time() - float(cached_at) > self.ttl_seconds:
            return None
        parsed = json.loads(payload_json)
        parsed["cached"] = True
        return parsed

    def set(self, indicator: str, payload: Dict[str, Any]) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO ioc_cache (indicator, payload_json, cached_at)
                VALUES (?, ?, ?)
                ON CONFLICT(indicator) DO UPDATE SET
                    payload_json = excluded.payload_json,
                    cached_at = excluded.cached_at
                """,
                (indicator, json.dumps(payload), time.time()),
            )


def _http_get_json(url: str, headers: Dict[str, str], timeout: float = 6.0) -> Dict[str, Any]:
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _http_post_json(url: str, headers: Dict[str, str], body: Dict[str, Any], timeout: float = 6.0) -> Dict[str, Any]:
    data = json.dumps(body).encode("utf-8")
    merged = {"Content-Type": "application/json", "Accept": "application/json", **headers}
    req = urllib.request.Request(url, data=data, headers=merged, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _query_virustotal(indicator: str, ioc_type: str) -> Dict[str, Any]:
    api_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        return {"provider": "VirusTotal", "status": "unconfigured", "score": None, "summary": "Set VIRUSTOTAL_API_KEY to enable"}
    endpoint = (
        f"https://www.virustotal.com/api/v3/ip_addresses/{urllib.parse.quote(indicator)}"
        if ioc_type == "ip"
        else f"https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(indicator)}"
    )
    data = _http_get_json(endpoint, {"x-apikey": api_key, "Accept": "application/json"})
    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    total = sum(int(v) for v in stats.values()) or 1
    score = min(100, int(((malicious * 1.0 + suspicious * 0.5) / max(total, 1)) * 100) + (35 if malicious >= 3 else 0))
    return {
        "provider": "VirusTotal",
        "status": "ok",
        "score": score,
        "summary": f"{malicious} malicious, {suspicious} suspicious across {total} engines",
    }


def _query_abuseipdb(indicator: str, ioc_type: str) -> Dict[str, Any]:
    if ioc_type != "ip":
        return {"provider": "AbuseIPDB", "status": "not_applicable", "score": None, "summary": "IPv4/IPv6 indicators only"}
    api_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
    if not api_key:
        return {"provider": "AbuseIPDB", "status": "unconfigured", "score": None, "summary": "Set ABUSEIPDB_API_KEY to enable"}
    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(indicator)}&maxAgeInDays=90"
    data = _http_get_json(url, {"Key": api_key, "Accept": "application/json"})
    rec = data.get("data", {})
    conf = int(rec.get("abuseConfidenceScore", 0))
    reports = int(rec.get("totalReports", 0))
    return {
        "provider": "AbuseIPDB",
        "status": "ok",
        "score": conf,
        "summary": f"Confidence {conf}% ({reports} abuse reports, ISP: {rec.get('isp', 'Unknown')})",
    }


def _query_greynoise(indicator: str, ioc_type: str) -> Dict[str, Any]:
    if ioc_type != "ip":
        return {"provider": "GreyNoise", "status": "not_applicable", "score": None, "summary": "IPv4 indicators only"}
    api_key = os.environ.get("GREYNOISE_API_KEY", "").strip()
    headers = {"Accept": "application/json", "User-Agent": "Project-Drumline-II/1.0"}
    if api_key:
        headers["key"] = api_key
    url = f"https://api.greynoise.io/v3/community/{urllib.parse.quote(indicator)}"
    try:
        data = _http_get_json(url, headers)
    except urllib.error.HTTPError as err:
        if err.code == 404:
            return {"provider": "GreyNoise", "status": "ok", "score": 15, "summary": "Not observed in mass internet background noise (targeted indicator)"}
        raise
    classification = str(data.get("classification", "unknown")).lower()
    score = 88 if classification == "malicious" else 10 if classification == "benign" else 45
    return {
        "provider": "GreyNoise",
        "status": "ok",
        "score": score,
        "summary": f"Classification: {classification} | Name: {data.get('name', 'Unknown')} | Noise: {data.get('noise', False)}",
    }


def _query_misp(indicator: str, _ioc_type: str) -> Dict[str, Any]:
    base_url = os.environ.get("MISP_BASE_URL", "").strip().rstrip("/")
    api_key = os.environ.get("MISP_API_KEY", "").strip()
    if not base_url or not api_key:
        return {"provider": "MISP", "status": "unconfigured", "score": None, "summary": "Set MISP_BASE_URL & MISP_API_KEY to enable"}
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme != "https":
        return {"provider": "MISP", "status": "error", "score": None, "summary": "MISP_BASE_URL must use https://"}
    data = _http_post_json(
        f"{base_url}/attributes/restSearch",
        {"Authorization": api_key},
        {"value": indicator, "limit": 10},
    )
    attrs = data.get("response", {}).get("Attribute", [])
    hit_count = len(attrs) if isinstance(attrs, list) else 0
    return {
        "provider": "MISP",
        "status": "ok",
        "score": min(100, 60 + hit_count * 10) if hit_count > 0 else 0,
        "summary": f"{hit_count} correlated MISP threat event attributes",
    }


async def enrich_single_ioc(
    indicator: str,
    cache: LocalIocCache,
    force_refresh: bool = False,
) -> Dict[str, Any]:
    ioc_type = classify_public_ioc(indicator)
    if not ioc_type:
        return {
            "indicator": indicator,
            "ioc_type": "invalid_or_private",
            "risk_score": 0,
            "verdict": "skipped",
            "cached": False,
            "providers": [],
        }

    if not force_refresh:
        cached = cache.get(indicator)
        if cached:
            return cached

    async def safe_run(fn: Any, label: str) -> Dict[str, Any]:
        try:
            return await asyncio.to_thread(fn, indicator, ioc_type)
        except Exception as exc:
            return {"provider": label, "status": "error", "score": None, "summary": f"Lookup error: {exc}"}

    providers = await asyncio.gather(
        safe_run(_query_virustotal, "VirusTotal"),
        safe_run(_query_abuseipdb, "AbuseIPDB"),
        safe_run(_query_greynoise, "GreyNoise"),
        safe_run(_query_misp, "MISP"),
    )

    valid_scores = [p["score"] for p in providers if isinstance(p.get("score"), int)]
    risk_score = int(round(sum(valid_scores) / len(valid_scores))) if valid_scores else 0
    verdict = (
        "malicious" if risk_score >= 70 else "suspicious" if risk_score >= 35 else "low_risk" if valid_scores else "unscored"
    )

    result = {
        "indicator": indicator,
        "ioc_type": ioc_type,
        "risk_score": risk_score,
        "verdict": verdict,
        "cached": False,
        "enriched_at_utc": datetime.now(timezone.utc).isoformat(),
        "providers": list(providers),
    }
    cache.set(indicator, result)
    return result


async def enrich_iocs_async(
    indicators: List[str],
    cache_path: Path = DEFAULT_CACHE_PATH,
    force_refresh: bool = False,
) -> List[Dict[str, Any]]:
    cache = LocalIocCache(db_path=cache_path)
    unique_iocs = sorted({i.strip().lower() for i in indicators if i.strip()})
    return list(await asyncio.gather(*(enrich_single_ioc(ioc, cache, force_refresh) for ioc in unique_iocs)))


def main() -> None:
    parser = argparse.ArgumentParser(description="Drumline II — Async Threat Intelligence Enrichment")
    parser.add_argument("--iocs", nargs="+", required=True, help="External IPv4 addresses or domains to score")
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE_PATH, help="SQLite cache path")
    parser.add_argument("--refresh", action="store_true", help="Bypass local TTL cache")
    args = parser.parse_args()

    results = asyncio.run(enrich_iocs_async(args.iocs, cache_path=args.cache, force_refresh=args.refresh))
    print(json.dumps({"enriched_at_utc": datetime.now(timezone.utc).isoformat(), "results": results}, indent=2))


if __name__ == "__main__":
    main()
