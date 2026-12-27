rule Drumline_Webshell_And_ReverseShell_Artifact
{
    meta:
        description = "Detects hidden PHP webshell drops and interactive /dev/tcp bash reverse shells in telemetry or staged artifacts"
        author = "Project Drumline II Detection Engineering"
        severity = "critical"
        mitre_id = "T1059.004"
        phase = "Execution"

    strings:
        $webshell_path = "/var/www/html/uploads/.cache_sync.php" nocase
        $rev_shell = "/dev/tcp/" nocase
        $bash_interactive = "/bin/bash -i" nocase
        $c2_stager = /curl\s+-s\s+https?:\/\/\d{1,3}(?:\.\d{1,3}){3}/

    condition:
        $webshell_path or ($rev_shell and $bash_interactive) or $c2_stager
}

rule Drumline_Masqueraded_Systemd_And_Ledger_Dump
{
    meta:
        description = "Detects masqueraded journald persistence units and unauthorized PostgreSQL payroll archive staging"
        author = "Project Drumline II Detection Engineering"
        severity = "critical"
        mitre_id = "T1021.004"
        phase = "Lateral Movement"

    strings:
        $fake_unit = "systemd-journal-sync.service" nocase
        $pg_dump = "pg_dump" nocase
        $ledger = "finance_ledger" nocase
        $enc_stage = "q3_payroll_archive.tar.gz.enc" nocase

    condition:
        $fake_unit or ($pg_dump and $ledger) or $enc_stage
}
