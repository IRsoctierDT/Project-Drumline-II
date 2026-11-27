# Forensic Evidence Chain of Custody Log

**Incident ID:** `INC-YYYY-XXXX`  
**Case Custodian:** `[SOC Tier 2 Analyst Name]`  
**Storage Vault:** `s3://soc-forensics-immutable-vault/INC-YYYY-XXXX/`

---

## 1. Evidence Inventory & Cryptographic Verification

| Artifact ID | Description | Source Host | Collected (UTC) | Size (Bytes) | SHA-256 Digest |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ART-001` | Multi-source log bundle (`nginx`, `auth`, `sysmon`, `zeek`) | `siem-corr-01` | `2026-10-14 02:51:00Z` | `48,210` | `e3b0c44298fc1c14...7852b855` |
| `ART-002` | Volatile memory dump (`LiME` capture) | `web-prod-02` | `2026-10-14 02:54:18Z` | `4,294,967,296` | `Pending verification` |
| `ART-003` | Compromised webshell (`/var/www/html/uploads/.cache_sync.php`) | `web-prod-02` | `2026-10-14 02:57:05Z` | `1,942` | `9b74c9897bac770f...2c981a10` |

---

## 2. Custody Transfer Log

| Timestamp (UTC) | Released By | Received By | Purpose / Action | Hash Verified? |
| :--- | :--- | :--- | :--- | :--- |
| `2026-10-14 02:52:00Z` | `soc-ir-bot` | `SOC Tier 2 Lead` | Initial triage & automated parsing (`log_analyzer.py`) | Yes |
| `2026-10-14 03:30:00Z` | `SOC Tier 2 Lead` | `Legal / GRC Counsel` | Compliance impact review for `finance_ledger` export | Yes |

---

## 3. Preservation Checklist
- [x] Raw logs exported in read-only format prior to host remediation.
- [x] SHA-256 digests computed immediately upon acquisition and re-verified before analysis.
- [x] All analysis executed against working copies; master vault objects retain WORM lock.
- [ ] Retention window confirmed with Legal Counsel (minimum 365 days for SOC 2 / PCI audit).
