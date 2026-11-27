# Formal Security Incident Report Template

> **Compliance Alignment:** NIST SP 800-61 Rev. 2 · ISO/IEC 27035 · SOC 2 CC7.4  
> **Classification:** `[TLP:RED | TLP:AMBER | TLP:GREEN | TLP:CLEAR]`

| Field | Value |
| :--- | :--- |
| **Incident ID** | `INC-YYYY-XXXX` |
| **Severity** | `[Critical | High | Medium | Low]` |
| **Detection Timestamp (UTC)** | `YYYY-MM-DD HH:MM:SS UTC` |
| **Containment Timestamp (UTC)** | `YYYY-MM-DD HH:MM:SS UTC` |
| **Lead Incident Commander** | `[Name / SOC Unit]` |
| **Evidence Archive SHA-256** | `[64-character hex digest]` |

---

## 1. Executive Summary (Non-Technical Audience)
- **What happened:** Summarize root cause, attack progression, and confirmed data/system impact in 3–5 plain-language sentences.
- **Business & Regulatory Impact:** Identify exposed datasets, affected customer workflows, and legal notification triggers.
- **Current Posture:** State containment status and expected return to normal operations.

---

## 2. Chronological Timeline of Events (UTC)
| Timestamp (UTC) | Phase | Host / Asset | Event Summary | Evidence ID |
| :--- | :--- | :--- | :--- | :--- |
| `HH:MM:SS` | Reconnaissance | `host-01` | Summary of observable activity | `EV-001` |

---

## 3. Technical Findings & Root Cause Analysis
### Finding 01 — `[Short Descriptive Title]`
- **Severity:** `[Critical / High / Medium]`
- **Affected Component:** `[Service / File / Endpoint]`
- **Evidence Citations:** `[EV-xxx, EV-yyy]`
- **Analysis:** Concise forensic explanation linking raw log artifacts to attacker actions.

---

## 4. Affected Systems & Accounts
### Systems
| Hostname | IP Address | Role | Impact | Containment Action |
| :--- | :--- | :--- | :--- | :--- |
| | | | | |

### Accounts
| Username | Privilege Level | Scope | Abuse Observed | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| | | | | |

---

## 5. Attacker Techniques Identified (MITRE ATT&CK)
| Technique ID | Tactic | Technique Name | Evidence Observed |
| :--- | :--- | :--- | :--- |
| `TXXXX.XXX` | | | |

---

## 6. Prioritized Recommendations
- [ ] **P0 (Immediate 0–24h):** `[Containment / Credential Rotation / Perimeter Block]` — *Owner:* `[Team]`
- [ ] **P1 (Short-Term 1–14d):** `[Vulnerability Patch / Segmentation / Hardening]` — *Owner:* `[Team]`
- [ ] **P2 (Long-Term 30–90d):** `[Architectural Prevention / Detection Engineering]` — *Owner:* `[Team]`

---

## 7. Sign-Off
- **Prepared By:** `[Analyst Name]` — *Date:* `YYYY-MM-DD`
- **Reviewed By (SOC Manager):** `[Reviewer Name]` — *Date:* `YYYY-MM-DD`
