#!/usr/bin/env python3
"""
Project Drumline II — Automated Multi-Source SOC Log Analyzer
Supports:
  1. Built-in high-confidence MITRE ATT&CK rules (DRL-001 through DRL-008)
  2. Native Sigma YAML rule ingestion & compilation (--sigma-dir)
  3. Native YARA rule ingestion & compilation (--yara-dir)
  4. Shannon entropy DNS tunneling detection
  5. Optional asynchronous IOC enrichment (--enrich via scripts/threat_enrichment.py)
  6. Optional SOAR containment queue generation (--soar-queue for DRL-003, DRL-007, DRL-008)

Runs with zero mandatory third-party dependencies (Python 3.9+ stdlib fallback parsers
for Sigma YAML and YARA; automatically accelerates with PyYAML/yara-python if installed).
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple


@dataclass
class CompiledRule:
    rule_id: str
    name: str
    severity: str
    mitre_id: str
    phase: str
    engine: str  # "builtin" | "sigma" | "yara"
    matcher: Callable[[str], bool]
    source_file: str = "builtin"


# Built-in high-confidence Drumline II rules
BUILTIN_SIGNATURES: List[Tuple[str, str, str, str, str, str]] = [
    (
        "DRL-001",
        "Web Reconnaissance & Sensitive File Probing",
        "medium",
        "T1595.003",
        "Reconnaissance",
        r"(Gobuster|sqlmap|\.env|\.git/config|wp-login)",
    ),
    (
        "DRL-002",
        "OpenSSH Brute-Force / Credential Stuffing Burst",
        "high",
        "T1110.004",
        "Initial Access",
        r"Failed password for (invalid user )?\S+ from (\d+\.\d+\.\d+\.\d+)",
    ),
    (
        "DRL-003",
        "Web Application Command Injection & Webshell Drop",
        "critical",
        "T1190",
        "Initial Access",
        r"(report_id=.*(%3B|;|\|\|).*(curl|wget|bash)|\.cache_sync\.php)",
    ),
    (
        "DRL-004",
        "Web Server Spawning Interactive Shell",
        "critical",
        "T1059.004",
        "Execution",
        r"parent=(php-fpm|nginx|www-data).*(bash|sh -i|find / -perm|uname -a)",
    ),
    (
        "DRL-005",
        "Cron Script Tampering & SUID Privilege Escalation",
        "critical",
        "T1548.001",
        "Privilege Escalation",
        r"(nightly_archive\.sh|chmod\s+4755|/tmp/\.sh)",
    ),
    (
        "DRL-006",
        "Masqueraded Systemd Persistence Service",
        "high",
        "T1543.002",
        "Persistence",
        r"(systemd-journal-sync|authorized_keys|systemctl enable)",
    ),
    (
        "DRL-007",
        "Cross-Zone Service Account SSH Lateral Pivot",
        "critical",
        "T1021.004",
        "Lateral Movement",
        r"(Accepted publickey for svc-backup from 10\.24\.12\.18|pg_dump.*finance_ledger)",
    ),
    (
        "DRL-008",
        "High-Entropy DNS Tunneling & Staging Exfiltration",
        "critical",
        "T1048.003",
        "Exfiltration",
        r"([a-f0-9]{20,}\.cdn-telemetry-update\.net|45\.142\.212\.61|q3_payroll_archive\.tar\.gz\.enc)",
    ),
]

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
DOMAIN_RE = re.compile(r"\b([a-z0-9-]{16,})\.([a-z0-9-]+\.[a-z]{2,})\b", re.IGNORECASE)
SIGMA_MITRE_TAG_RE = re.compile(r"attack\.(t\d{4}(?:\.\d{3})?)", re.IGNORECASE)

SIGMA_TACTIC_TO_PHASE: Dict[str, str] = {
    "attack.reconnaissance": "Reconnaissance",
    "attack.initial_access": "Initial Access",
    "attack.execution": "Execution",
    "attack.persistence": "Persistence",
    "attack.privilege_escalation": "Privilege Escalation",
    "attack.lateral_movement": "Lateral Movement",
    "attack.exfiltration": "Exfiltration",
    "attack.credential_access": "Initial Access",
}


def load_builtin_rules() -> List[CompiledRule]:
    compiled: List[CompiledRule] = []
    for rule_id, name, severity, mitre_id, phase, raw_pat in BUILTIN_SIGNATURES:
        rx = re.compile(raw_pat, re.IGNORECASE)
        compiled.append(
            CompiledRule(
                rule_id=rule_id,
                name=name,
                severity=severity,
                mitre_id=mitre_id,
                phase=phase,
                engine="builtin",
                matcher=lambda line, _rx=rx: bool(_rx.search(line)),
            )
        )
    return compiled


# ---------------------------------------------------------------------------
# Native Sigma YAML Parser & Compiler (PyYAML fast-path + zero-dep fallback)
# ---------------------------------------------------------------------------

def _unquote_yaml_scalar(value: str) -> str:
    val = value.strip()
    if len(val) >= 2 and ((val[0] == "'" and val[-1] == "'") or (val[0] == '"' and val[-1] == '"')):
        return val[1:-1]
    return val


def parse_sigma_yaml(text: str) -> Dict[str, Any]:
    """Parse Sigma YAML document using PyYAML if available, else a deterministic stdlib parser."""
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text)
        if isinstance(loaded, dict):
            return loaded
    except Exception:
        pass

    doc: Dict[str, Any] = {"tags": [], "detection": {}}
    lines = text.splitlines()
    section: Optional[str] = None
    current_det_key: Optional[str] = None
    current_field_key: Optional[str] = None

    for raw in lines:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        stripped = raw.strip()

        if indent == 0 and ":" in stripped:
            key, _, val = stripped.partition(":")
            key = key.strip()
            val = val.strip()
            current_det_key = None
            current_field_key = None
            if val:
                doc[key] = _unquote_yaml_scalar(val)
                section = None
            else:
                section = key
                if key not in doc:
                    doc[key] = [] if key in {"tags", "falsepositives"} else {}
            continue

        if section == "tags" and stripped.startswith("- "):
            doc.setdefault("tags", []).append(_unquote_yaml_scalar(stripped[2:]))
            continue

        if section == "detection":
            if indent == 2 and ":" in stripped:
                det_key, _, det_val = stripped.partition(":")
                det_key = det_key.strip()
                det_val = det_val.strip()
                if det_key == "condition":
                    doc["detection"]["condition"] = _unquote_yaml_scalar(det_val)
                    current_det_key = None
                    current_field_key = None
                elif det_val:
                    doc["detection"][det_key] = _unquote_yaml_scalar(det_val)
                    current_det_key = det_key
                    current_field_key = None
                else:
                    doc["detection"][det_key] = {}
                    current_det_key = det_key
                    current_field_key = None
            elif current_det_key and indent == 4:
                if stripped.startswith("- "):
                    if not isinstance(doc["detection"][current_det_key], list):
                        doc["detection"][current_det_key] = []
                    doc["detection"][current_det_key].append(_unquote_yaml_scalar(stripped[2:]))
                elif ":" in stripped:
                    fkey, _, fval = stripped.partition(":")
                    fkey = fkey.strip()
                    fval = fval.strip()
                    current_field_key = fkey
                    target = doc["detection"][current_det_key]
                    if isinstance(target, dict):
                        target[fkey] = _unquote_yaml_scalar(fval) if fval else []
            elif current_det_key and current_field_key and indent >= 6 and stripped.startswith("- "):
                target = doc["detection"][current_det_key]
                if isinstance(target, dict):
                    vals = target.setdefault(current_field_key, [])
                    if isinstance(vals, list):
                        vals.append(_unquote_yaml_scalar(stripped[2:]))

    return doc


def _compile_sigma_value_matcher(modifier_parts: List[str], values: Any) -> Callable[[str], bool]:
    val_list = values if isinstance(values, list) else [values]
    str_vals = [str(v) for v in val_list]
    require_all = "all" in modifier_parts

    if "re" in modifier_parts:
        compiled = [re.compile(v, re.IGNORECASE) for v in str_vals]
        return (
            (lambda text, _c=compiled: all(bool(rx.search(text)) for rx in _c))
            if require_all
            else (lambda text, _c=compiled: any(bool(rx.search(text)) for rx in _c))
        )

    lowered = [v.lower() for v in str_vals]
    if "startswith" in modifier_parts:
        return (
            (lambda text, _l=lowered: all(text.lower().startswith(v) for v in _l))
            if require_all
            else (lambda text, _l=lowered: any(text.lower().startswith(v) for v in _l))
        )
    if "endswith" in modifier_parts:
        return (
            (lambda text, _l=lowered: all(text.lower().endswith(v) for v in _l))
            if require_all
            else (lambda text, _l=lowered: any(text.lower().endswith(v) for v in _l))
        )

    # Default & |contains behavior
    return (
        (lambda text, _l=lowered: all(v in text.lower() for v in _l))
        if require_all
        else (lambda text, _l=lowered: any(v in text.lower() for v in _l))
    )


def _eval_sigma_condition(condition: str, results: Dict[str, bool]) -> bool:
    """Safely evaluate Sigma boolean condition expressions without eval()."""
    expr = condition.strip()

    # Expand quantifiers like "1 of selection_*" or "all of them"
    def replace_quantifier(match: re.Match[str]) -> str:
        quant = match.group(1).lower()
        target = match.group(2)
        if target == "them":
            matched_keys = list(results.keys())
        else:
            prefix = target.rstrip("*")
            matched_keys = [k for k in results.keys() if k.startswith(prefix)]
        truths = [results[k] for k in matched_keys]
        if quant == "all":
            val = bool(truths) and all(truths)
        else:
            val = any(truths)
        return "TRUE" if val else "FALSE"

    expr = re.sub(r"\b(1|any|all)\s+of\s+([A-Za-z0-9_*]+)\b", replace_quantifier, expr, flags=re.IGNORECASE)

    # Tokenize safe boolean expression: identifiers, (, ), and, or, not, TRUE, FALSE
    tokens = re.findall(r"\(|\)|\b(?:and|or|not|TRUE|FALSE)\b|[A-Za-z0-9_]+", expr, flags=re.IGNORECASE)
    pos = 0

    def parse_or() -> bool:
        nonlocal pos
        left = parse_and()
        while pos < len(tokens) and tokens[pos].lower() == "or":
            pos += 1
            right = parse_and()
            left = left or right
        return left

    def parse_and() -> bool:
        nonlocal pos
        left = parse_not()
        while pos < len(tokens) and tokens[pos].lower() == "and":
            pos += 1
            right = parse_not()
            left = left and right
        return left

    def parse_not() -> bool:
        nonlocal pos
        if pos < len(tokens) and tokens[pos].lower() == "not":
            pos += 1
            return not parse_not()
        return parse_atom()

    def parse_atom() -> bool:
        nonlocal pos
        if pos >= len(tokens):
            return False
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            val = parse_or()
            if pos < len(tokens) and tokens[pos] == ")":
                pos += 1
            return val
        pos += 1
        if tok == "TRUE":
            return True
        if tok == "FALSE":
            return False
        return bool(results.get(tok, False))

    return parse_or() if tokens else any(results.values())


def compile_sigma_rule(yaml_text: str, source_name: str = "inline.yml") -> CompiledRule:
    doc = parse_sigma_yaml(yaml_text)
    title = str(doc.get("title") or Path(source_name).stem)
    raw_id = str(doc.get("id") or hashlib.sha256(title.encode("utf-8")).hexdigest()[:8])
    rule_id = f"SIGMA-{raw_id[:8].upper()}"
    level = str(doc.get("level") or "medium").lower()
    severity = level if level in {"critical", "high", "medium", "low", "info"} else "medium"

    tags = doc.get("tags") if isinstance(doc.get("tags"), list) else []
    mitre_id = "T1059"
    phase = "Execution"
    for tag in tags:
        tag_s = str(tag).lower()
        m = SIGMA_MITRE_TAG_RE.search(tag_s)
        if m:
            mitre_id = m.group(1).upper()
        if tag_s in SIGMA_TACTIC_TO_PHASE:
            phase = SIGMA_TACTIC_TO_PHASE[tag_s]

    detection = doc.get("detection") if isinstance(doc.get("detection"), dict) else {}
    condition = str(detection.get("condition") or "1 of them")

    selection_matchers: Dict[str, Callable[[str], bool]] = {}
    for sel_name, sel_body in detection.items():
        if sel_name == "condition":
            continue
        if isinstance(sel_body, dict):
            field_fns: List[Callable[[str], bool]] = []
            for field_spec, values in sel_body.items():
                parts = str(field_spec).split("|")
                modifiers = [p.lower() for p in parts[1:]]
                field_fns.append(_compile_sigma_value_matcher(modifiers, values))
            selection_matchers[sel_name] = lambda line, _fns=field_fns: bool(_fns) and all(fn(line) for fn in _fns)
        elif isinstance(sel_body, list):
            fn = _compile_sigma_value_matcher(["contains"], sel_body)
            selection_matchers[sel_name] = fn
        else:
            fn = _compile_sigma_value_matcher(["contains"], [sel_body])
            selection_matchers[sel_name] = fn

    def evaluate(line: str) -> bool:
        if not selection_matchers:
            return False
        res_map = {name: fn(line) for name, fn in selection_matchers.items()}
        return _eval_sigma_condition(condition, res_map)

    return CompiledRule(
        rule_id=rule_id,
        name=title,
        severity=severity,
        mitre_id=mitre_id,
        phase=phase,
        engine="sigma",
        matcher=evaluate,
        source_file=source_name,
    )


def load_sigma_directory(sigma_dir: Path) -> List[CompiledRule]:
    rules: List[CompiledRule] = []
    if not sigma_dir.exists() or not sigma_dir.is_dir():
        return rules
    for path in sorted(sigma_dir.glob("*.yml")) + sorted(sigma_dir.glob("*.yaml")):
        rules.append(compile_sigma_rule(path.read_text(encoding="utf-8"), source_name=path.name))
    return rules


# ---------------------------------------------------------------------------
# Native YARA Rule Parser & Compiler (zero-dep regex/string engine)
# ---------------------------------------------------------------------------

YARA_RULE_RE = re.compile(
    r"rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([\s\S]*?)\n\}",
    re.MULTILINE,
)


def compile_yara_rules(yara_text: str, source_name: str = "inline.yar") -> List[CompiledRule]:
    compiled: List[CompiledRule] = []
    for match in YARA_RULE_RE.finditer(yara_text):
        rule_name = match.group(1)
        body = match.group(2)

        meta: Dict[str, str] = {}
        meta_m = re.search(r"meta\s*:([\s\S]*?)(?=strings\s*:|condition\s*:|$)", body)
        if meta_m:
            for k, v in re.findall(r'([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]*)"', meta_m.group(1)):
                meta[k.lower()] = v

        string_matchers: Dict[str, Callable[[str], bool]] = {}
        str_m = re.search(r"strings\s*:([\s\S]*?)(?=condition\s*:|$)", body)
        if str_m:
            for raw_line in str_m.group(1).splitlines():
                line = raw_line.strip()
                if not line or line.startswith("//"):
                    continue
                # Quoted string literal
                q_m = re.match(r'(\$[A-Za-z0-9_]+)\s*=\s*"((?:[^"\\]|\\.)*)"(.*)$', line)
                if q_m:
                    ident, lit, mods = q_m.group(1), q_m.group(2), q_m.group(3).lower()
                    unescaped = lit.replace(r"\"", '"').replace(r"\\", "\\")
                    if "nocase" in mods:
                        needle = unescaped.lower()
                        string_matchers[ident] = lambda text, _n=needle: _n in text.lower()
                    else:
                        string_matchers[ident] = lambda text, _n=unescaped: _n in text
                    continue
                # Regex literal /.../i (handles escaped slashes like \/)
                r_m = re.match(r"(\$[A-Za-z0-9_]+)\s*=\s*/((?:\\.|[^/\\])+)/([is]*)(?:\s.*)?$", line)
                if r_m:
                    ident, pattern, flags_s = r_m.group(1), r_m.group(2), r_m.group(3)
                    flags = re.IGNORECASE if "i" in flags_s else 0
                    rx = re.compile(pattern, flags)
                    string_matchers[ident] = lambda text, _rx=rx: bool(_rx.search(text))

        cond_m = re.search(r"condition\s*:([\s\S]*)$", body)
        condition = cond_m.group(1).strip() if cond_m else "any of them"

        def make_eval(
            _matchers: Dict[str, Callable[[str], bool]], _cond: str
        ) -> Callable[[str], bool]:
            def _eval(text: str) -> bool:
                if not _matchers:
                    return False
                res = {k: fn(text) for k, fn in _matchers.items()}
                # Normalize $ident -> ident for boolean parser
                norm_res = {k.lstrip("$"): v for k, v in res.items()}
                norm_cond = re.sub(r"\$([A-Za-z0-9_*]+)", r"\1", _cond)
                return _eval_sigma_condition(norm_cond, norm_res)

            return _eval

        severity = meta.get("severity", "high").lower()
        if severity not in {"critical", "high", "medium", "low", "info"}:
            severity = "high"

        compiled.append(
            CompiledRule(
                rule_id=f"YARA-{rule_name[:12].upper()}",
                name=meta.get("description") or rule_name,
                severity=severity,
                mitre_id=meta.get("mitre_id", "T1059.004").upper(),
                phase=meta.get("phase", "Execution"),
                engine="yara",
                matcher=make_eval(string_matchers, condition),
                source_file=source_name,
            )
        )
    return compiled


def load_yara_directory(yara_dir: Path) -> List[CompiledRule]:
    rules: List[CompiledRule] = []
    if not yara_dir.exists() or not yara_dir.is_dir():
        return rules
    for path in sorted(yara_dir.glob("*.yar")) + sorted(yara_dir.glob("*.yara")):
        rules.extend(compile_yara_rules(path.read_text(encoding="utf-8"), source_name=path.name))
    return rules


# ---------------------------------------------------------------------------
# Core Analysis Pipeline
# ---------------------------------------------------------------------------

def shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy in bits per character for DNS tunneling detection."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def extract_external_ips(line: str) -> List[str]:
    ips = set(IPV4_RE.findall(line))
    return sorted(
        ip for ip in ips
        if not (
            ip.startswith("10.")
            or ip.startswith("127.")
            or ip.startswith("192.168.")
            or ip.startswith("169.254.")
        )
    )


def analyze_lines(lines: List[str], rules: List[CompiledRule]) -> Dict[str, Any]:
    detections: List[Dict[str, Any]] = []
    severity_counts: Counter[str] = Counter()
    mitre_counts: Counter[str] = Counter()
    engine_counts: Counter[str] = Counter()
    ioc_ips: set[str] = set()
    ioc_domains: set[str] = set()
    total_lines = 0

    for line_no, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        total_lines += 1

        matched_rules = [rule for rule in rules if rule.matcher(line)]

        entropy_hit = False
        for sub, root_domain in DOMAIN_RE.findall(line):
            if shannon_entropy(sub) >= 3.8:
                entropy_hit = True
                ioc_domains.add(root_domain.lower())

        if matched_rules or entropy_hit:
            ext_ips = extract_external_ips(line)
            ioc_ips.update(ext_ips)

            primary = matched_rules[0] if matched_rules else None
            rule_id = primary.rule_id if primary else "DRL-ENTROPY"
            rule_name = primary.name if primary else "High-Entropy Subdomain Anomaly"
            severity = primary.severity if primary else "high"
            mitre_id = primary.mitre_id if primary else "T1048.003"
            phase = primary.phase if primary else "Exfiltration"
            engine = primary.engine if primary else "heuristic"

            severity_counts[severity] += 1
            mitre_counts[mitre_id] += 1
            engine_counts[engine] += 1

            detections.append(
                {
                    "evidence_id": f"EV-{line_no:03d}",
                    "line_number": line_no,
                    "rule_id": rule_id,
                    "matched_rule_ids": [r.rule_id for r in matched_rules] or [rule_id],
                    "rule_name": rule_name,
                    "engine": engine,
                    "severity": severity,
                    "mitre_id": mitre_id,
                    "phase": phase,
                    "external_ips": ext_ips,
                    "raw": line,
                }
            )

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "rules_loaded": {
            "total": len(rules),
            "builtin": sum(1 for r in rules if r.engine == "builtin"),
            "sigma": sum(1 for r in rules if r.engine == "sigma"),
            "yara": sum(1 for r in rules if r.engine == "yara"),
        },
        "metrics": {
            "total_events_analyzed": total_lines,
            "total_detections": len(detections),
            "severity_breakdown": dict(severity_counts),
            "mitre_technique_counts": dict(mitre_counts),
            "engine_hit_breakdown": dict(engine_counts),
        },
        "iocs": {
            "external_ips": sorted(ioc_ips),
            "suspicious_domains": sorted(ioc_domains),
        },
        "detections": detections,
    }


def analyze_log_file(
    input_path: Path,
    sigma_dir: Optional[Path] = None,
    yara_dir: Optional[Path] = None,
    enable_enrichment: bool = False,
    soar_queue_path: Optional[Path] = None,
) -> Dict[str, Any]:
    rules = load_builtin_rules()
    if sigma_dir:
        rules.extend(load_sigma_directory(sigma_dir))
    if yara_dir:
        rules.extend(load_yara_directory(yara_dir))

    raw_lines = input_path.read_text(encoding="utf-8", errors="replace").splitlines()
    result = analyze_lines(raw_lines, rules)
    result["source_file"] = str(input_path)
    result["evidence_sha256"] = sha256_file(input_path)

    if enable_enrichment:
        try:
            from threat_enrichment import enrich_iocs_async  # type: ignore

            all_iocs = list(result["iocs"]["external_ips"]) + list(result["iocs"]["suspicious_domains"])
            result["threat_enrichment"] = asyncio.run(enrich_iocs_async(all_iocs))
        except Exception as exc:
            result["threat_enrichment_error"] = str(exc)

    if soar_queue_path:
        try:
            from soar_dispatcher import build_approval_queue  # type: ignore

            queue = build_approval_queue(result["detections"])
            soar_queue_path.parent.mkdir(parents=True, exist_ok=True)
            soar_queue_path.write_text(json.dumps(queue, indent=2), encoding="utf-8")
            result["soar_pending_actions"] = len(queue.get("actions", []))
        except Exception as exc:
            result["soar_queue_error"] = str(exc)

    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Drumline II — Automated SOC Log Analyzer (Sigma + YARA)")
    parser.add_argument("--input", required=True, type=Path, help="Path to raw multi-source log file")
    parser.add_argument("--output", required=True, type=Path, help="Path to write JSON triage findings")
    parser.add_argument("--sigma-dir", type=Path, default=Path("rules/sigma"), help="Directory of Sigma .yml rules")
    parser.add_argument("--yara-dir", type=Path, default=Path("rules/yara"), help="Directory of YARA .yar rules")
    parser.add_argument("--enrich", action="store_true", help="Run async VirusTotal/AbuseIPDB/GreyNoise/MISP IOC scoring")
    parser.add_argument("--soar-queue", type=Path, default=None, help="Output path for SOAR human-in-the-loop approval queue JSON")
    args = parser.parse_args()

    result = analyze_log_file(
        input_path=args.input,
        sigma_dir=args.sigma_dir,
        yara_dir=args.yara_dir,
        enable_enrichment=args.enrich,
        soar_queue_path=args.soar_queue,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")

    metrics = result["metrics"]
    rl = result["rules_loaded"]
    print(
        f"[Drumline II] Analyzed {metrics['total_events_analyzed']} events | "
        f"Detections: {metrics['total_detections']} | "
        f"Rules: {rl['builtin']} builtin, {rl['sigma']} Sigma, {rl['yara']} YARA | "
        f"SHA-256: {result['evidence_sha256'][:16]}..."
    )


if __name__ == "__main__":
    main()
