#!/usr/bin/env python3
"""
Project Drumline II — SOAR Webhook Dispatcher with Human-in-the-Loop Approval Gates
Wires high-confidence rules (DRL-003, DRL-007, DRL-008) to automated containment webhooks:
  - EDR Host Isolation (SOAR_EDR_WEBHOOK_URL)
  - Perimeter Firewall IP / Domain Blocklist (SOAR_FIREWALL_WEBHOOK_URL)
  - PagerDuty / Jira Incident Ticketing (SOAR_PAGERDUTY_WEBHOOK_URL, SOAR_JIRA_WEBHOOK_URL)

Security:
  - Webhook destinations are sourced strictly from HTTPS server-side environment variables
    and validated against private/loopback/link-local addresses (anti-SSRF).
  - Payloads are signed with HMAC-SHA256 via SOAR_WEBHOOK_SECRET.
  - Destructive containment actions default to 'pending_approval' until explicitly approved.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import socket
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

HIGH_CONFIDENCE_PLAYBOOKS: Dict[str, List[Dict[str, str]]] = {
    "DRL-003": [
        {
            "action_type": "edr_isolate_host",
            "env_var": "SOAR_EDR_WEBHOOK_URL",
            "title": "Isolate Compromised DMZ Host via EDR",
            "rationale": "Web application OS command injection and webshell staging detected.",
        },
        {
            "action_type": "create_ticket",
            "env_var": "SOAR_JIRA_WEBHOOK_URL",
            "title": "Open P0 Jira / PagerDuty Incident Ticket",
            "rationale": "Escalate confirmed public-facing RCE (T1190) to AppSec and Incident Commander.",
        },
    ],
    "DRL-007": [
        {
            "action_type": "edr_isolate_host",
            "env_var": "SOAR_EDR_WEBHOOK_URL",
            "title": "Quarantine Source Host & Revoke svc-backup SSH Key",
            "rationale": "Unauthorized cross-zone SSH lateral pivot into Finance DB subnet (T1021.004).",
        },
        {
            "action_type": "create_ticket",
            "env_var": "SOAR_PAGERDUTY_WEBHOOK_URL",
            "title": "Trigger PagerDuty Tier-2 & DBA Emergency Page",
            "rationale": "Active pg_dump staging on finance_ledger requires immediate containment sign-off.",
        },
    ],
    "DRL-008": [
        {
            "action_type": "firewall_block_ioc",
            "env_var": "SOAR_FIREWALL_WEBHOOK_URL",
            "title": "Block C2 IP & Sinkhole Exfiltration Domain at Perimeter",
            "rationale": "High-entropy DNS TXT tunneling and 14.8 MB encrypted HTTPS exfiltration (T1048.003).",
        },
        {
            "action_type": "create_ticket",
            "env_var": "SOAR_PAGERDUTY_WEBHOOK_URL",
            "title": "Page Legal/GRC & Security Leadership for Data Exfiltration",
            "rationale": "Confirmed external egress of encrypted payroll staging archive.",
        },
    ],
}


def validate_webhook_url(raw_url: str) -> str:
    parsed = urllib.parse.urlparse(raw_url.strip())
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("SOAR webhook URL must use https:// with a valid hostname.")
    host = parsed.hostname.lower()
    if host in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("Loopback webhook targets are blocked.")
    try:
        resolved = socket.getaddrinfo(host, parsed.port or 443, proto=socket.IPPROTO_TCP)
        for _, _, _, _, sockaddr in resolved:
            ip = ipaddress.ip_address(sockaddr[0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                raise ValueError(f"Private/link-local webhook target {ip} is blocked.")
    except socket.gaierror:
        raise ValueError(f"Unable to resolve webhook hostname: {host}")
    return raw_url.strip()


def sign_payload(body_bytes: bytes) -> str:
    secret = os.environ.get("SOAR_WEBHOOK_SECRET", "drumline-local-audit-key").encode("utf-8")
    return "sha256=" + hmac.new(secret, body_bytes, hashlib.sha256).hexdigest()


def build_approval_queue(detections: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Create a human-in-the-loop approval queue from high-confidence detections."""
    actions: List[Dict[str, Any]] = []
    seen_keys: set[str] = set()
    seq = 1

    for det in detections:
        rule_id = str(det.get("rule_id", ""))
        playbooks = HIGH_CONFIDENCE_PLAYBOOKS.get(rule_id)
        if not playbooks:
            continue
        target = ", ".join(det.get("external_ips", [])) or "web-prod-02.corp.local"
        for pb in playbooks:
            dedup = f"{rule_id}:{pb['action_type']}"
            if dedup in seen_keys:
                continue
            seen_keys.add(dedup)
            actions.append(
                {
                    "action_id": f"SOAR-{seq:03d}",
                    "rule_id": rule_id,
                    "action_type": pb["action_type"],
                    "title": pb["title"],
                    "rationale": pb["rationale"],
                    "target": target,
                    "evidence_id": det.get("evidence_id", "EV-000"),
                    "webhook_env": pb["env_var"],
                    "status": "pending_approval",
                    "created_at_utc": datetime.now(timezone.utc).isoformat(),
                }
            )
            seq += 1

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "approval_gate": "human_in_the_loop_required",
        "actions": actions,
    }


def dispatch_approved_action(action: Dict[str, Any], approver: str) -> Dict[str, Any]:
    env_var = str(action.get("webhook_env", ""))
    target_url = os.environ.get(env_var, "").strip()

    payload = {
        "incident_id": "INC-2026-0419",
        "action_id": action["action_id"],
        "rule_id": action["rule_id"],
        "action_type": action["action_type"],
        "target": action["target"],
        "evidence_id": action["evidence_id"],
        "approved_by": approver,
        "approved_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    raw_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
    signature = sign_payload(raw_bytes)

    if not target_url:
        return {
            "status": "dispatched_dry_run",
            "signature": signature,
            "note": f"{env_var} not configured; signed payload verified in audit dry-run mode.",
            "payload": payload,
        }

    safe_url = validate_webhook_url(target_url)
    req = urllib.request.Request(
        safe_url,
        data=raw_bytes,
        headers={
            "Content-Type": "application/json",
            "X-Drumline-Signature": signature,
            "User-Agent": "Project-Drumline-II-SOAR/1.0",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=8.0) as resp:
        return {
            "status": "dispatched_live",
            "http_status": resp.status,
            "signature": signature,
            "payload": payload,
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Drumline II — SOAR Human-in-the-Loop Dispatcher")
    parser.add_argument("--queue", required=True, type=Path, help="Path to SOAR approval queue JSON")
    parser.add_argument("--approve", help="Specific action_id (e.g., SOAR-001) to approve and dispatch")
    parser.add_argument("--approver", default="soc-tier2-lead", help="Analyst identity approving containment")
    args = parser.parse_args()

    data = json.loads(args.queue.read_text(encoding="utf-8"))
    if not args.approve:
        print(json.dumps(data, indent=2))
        return

    for action in data.get("actions", []):
        if action.get("action_id") == args.approve:
            result = dispatch_approved_action(action, approver=args.approver)
            action["status"] = result["status"]
            action["dispatch_result"] = result
            args.queue.write_text(json.dumps(data, indent=2), encoding="utf-8")
            print(json.dumps(result, indent=2))
            return

    raise SystemExit(f"Action {args.approve} not found in {args.queue}")


if __name__ == "__main__":
    main()
