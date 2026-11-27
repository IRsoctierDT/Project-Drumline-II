# Analyst Forensic Notes & Triage Methodology — INC-2026-0419

## 1. Investigation Scope & Initial Trigger
- **Triggering Alert:** SIEM Correlation Rule `INC-2026-0419` fired at `02:44:12 UTC` combining cross-zone SSH authentication (`DRL-007`) and anomalous high-entropy DNS TXT queries (`DRL-008`) originating from DMZ server `web-prod-02.corp.local` (`10.24.12.18`).
- **Datasets Correlated:**
  1. `nginx_access.log` (`web-prod-02`)
  2. `auth.log` (`web-prod-02`, `db-fin-01`)
  3. `sysmon_edr.json` (`web-prod-02`, `db-fin-01`)
  4. `zeek_dns.log` (`dns-rec-01`)

---

## 2. Hypothesis Testing & Pivots

### Hypothesis A — Was SSH Brute-Force the Initial Access Vector?
- **Observation:** `EV-006` through `EV-009` show rapid failed SSH password attempts from `91.214.124.18` at `01:22 UTC`.
- **Verdict:** **Ruled Out (Decoy / Failed Attempt).** Zero successful password logins occurred from external IPs. `m.chen` login at `01:18 UTC` (`EV-005`) was verified as legitimate internal VPN public-key auth.

### Hypothesis B — How Did the Attacker Land on `web-prod-02`?
- **Observation:** Pivoting from `91.214.124.18` in `nginx_access.log` surfaced `EV-010` (`01:26:55 UTC`): URL-encoded semicolon injection (`%3Bcurl`) in `/api/v1/export?report_id=104...` fetching `stager.txt` from `45.142.212.61` into `/var/www/html/uploads/.cache_sync.php`.
- **Verdict:** **Confirmed Initial Access (`T1190`).** Confirmed 68 seconds later by HTTP 200 POST invocation (`EV-011`) and Sysmon `php-fpm -> /bin/bash -i` reverse shell (`EV-013`).

### Hypothesis C — Escalation & Database Exposure Scope
- **Observation:** `EV-016` reveals `www-data` appending `chmod 4755 /tmp/.sh` to world-writable `/opt/scripts/nightly_archive.sh`. Root execution occurred at `01:45:01 UTC` (`EV-017`).
- **Lateral Pivot:** `EV-022` proves `svc-backup` key reuse from `10.24.12.18` to `db-fin-01` (`10.24.30.44`), followed by `pg_dump -U backup_ro finance_ledger` (`EV-023`) and AES-256 encryption (`EV-024`).
- **Exfiltration Quantification:** `EV-028` records `bytes_out: 15518924` (~14.8 MB) posted over TLS to `45.142.212.61:443`. Preceding DNS TXT beacons (`EV-025`–`EV-027`) carried Shannon entropy > 4.1 bits/char to `cdn-telemetry-update.net`, likely serving as C2 staging handshake / encryption key relay.

---

## 3. Extracted Indicators of Compromise (IOCs)
- **IPs:** `185.220.101.42` (Recon/Tor), `91.214.124.18` (Exploit Source), `45.142.212.61` (C2 & Exfil Drop)
- **Domains:** `cdn-telemetry-update.net`
- **File Paths:** `/var/www/html/uploads/.cache_sync.php`, `/tmp/.sh`, `/etc/systemd/system/systemd-journal-sync.service`, `/usr/local/lib/.jhelper`, `/tmp/.pg_stage/q3_payroll_archive.tar.gz.enc`
- **Compromised Key Fingerprint:** `RSA SHA256:9tR4LmQ2v8` (`svc-backup`)
