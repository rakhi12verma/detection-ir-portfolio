# Detection Engineering, Threat Hunting, Incident Response & AI Security Lab

Personal hands-on security portfolio covering **Detection Engineering** (Sigma, YARA, YARA-L, KQL), **Threat Hunting**, **Incident Response**, **SOAR Automation**, and **AI/LLM Security**.

Labs and artifacts will be added incrementally as hands-on exercises are completed.

## Featured Incident Walkthroughs & Detections

- [`incident-reports/inc-2026-0142-fileless-powershell-phishing.md`](incident-reports/inc-2026-0142-fileless-powershell-phishing.md) — Complete P1 SOC L3/L4 walkthrough (synthetic reconstruction) covering **CrowdStrike Falcon (LogScale CQL & RTR)**, **Proofpoint ATP/TAP**, **Splunk (Windows `4688`, PowerShell `4104/4103/400/403`, Defender/AMSI, Sysmon `1–26`, `tstats`)**, **Proxy/FW/DNS/Zeek**, **AD/Entra ID**, **MDE KQL**, **DFIR/Volatility 3**, containment, root-cause gap analysis & detections.
- [`incident-reports/inc-2026-0142-interview-prep.md`](incident-reports/inc-2026-0142-interview-prep.md) — 20-sec/60-sec briefings, 3-minute STAR pitch, Windows/Sysmon/Log-Source/16-Query revision tables, 19 tough SOC L3/L4 Q&As, and interviewer traps to avoid.
- [`incident-reports/cld-01-public-s3-bucket-exposure.md`](incident-reports/cld-01-public-s3-bucket-exposure.md) — Complete Cloud IR walkthrough (`Medium → High`, synthetic reconstruction) for a **publicly exposed S3 bucket** covering **AWS Config, Security Hub, Macie, CloudTrail (`jq`/Splunk), S3 Server Access Logs vs. Data Events (Athena SQL), IAM Access Analyzer**, Azure/GCP equivalents, containment & SCP/Terraform CI hardening.
- [`incident-reports/cld-01-interview-prep.md`](incident-reports/cld-01-interview-prep.md) — First-person 20-sec/60-sec briefings, 3-minute STAR walkthrough, CloudTrail/S3 API & 9-query revision tables, 10 tough Cloud IR Q&As, and red-flag traps.
- [`incident-reports/inc-2026-0512-ransomware-dual-scenario.md`](incident-reports/inc-2026-0512-ransomware-dual-scenario.md) — Dual-scenario P1 ransomware walkthrough (**no `WINWORD.EXE` / no `powershell.exe`**): **Scenario A (`FIN-LAP-0388`)** SEO-poisoned `.iso` + signed-binary DLL side-loading + failed `vssadmin` + OneDrive sync; **Scenario B (`PAY-APP-004` / `DB-SETTLE-001`)** unpatched SSL-VPN CVE + `comsvcs.dll` LSASS dump + renamed `rclone.exe` `18 GB` double extortion + `PsExec` detonation + `DC01` Tier-0 check + clean-room restore & CERT-In 6-hr clock. Includes ASCII process trees & 7-phase Cyber Kill Chain.
- [`incident-reports/inc-2026-0512-interview-prep.md`](incident-reports/inc-2026-0512-interview-prep.md) — Companion interview prep guide with 30-sec/60-sec spoken openings, side-by-side cheat sheet, Windows/`VHDMP`/Sysmon/query revision tables, 12 tough ransomware Q&As, and red-flag traps.
- [`incident-reports/hunt-01-evtx-lateral-pth.md`](incident-reports/hunt-01-evtx-lateral-pth.md) — Real EVTX threat hunt using **Hayabusa v4.5.2** on `EVTX-ATTACK-SAMPLES` captures (`LM_4624_mimikatz_sekurlsa_pth_source_machine.evtx` & `LM_wmiexec_impacket_sysmon_whoami.evtx`): `1102` + `4624 Type 9` correlation, blank `4688` command-line blind spot, and Impacket `wmiexec.py` loopback SMB output redirection.
- [`soar-automation/ssh_fail_parser.py`](soar-automation/ssh_fail_parser.py) — Python OpenSSH failed-login parser (`Counter` + `defaultdict(set)` + `min_failures` filter + malformed-line handling) with `pytest` tests in [`soar-automation/tests/test_ssh_fail_parser.py`](soar-automation/tests/test_ssh_fail_parser.py).
- [`detections/sigma/win_ps_scriptblock_download_and_decode.yml`](detections/sigma/win_ps_scriptblock_download_and_decode.yml) — Validated Sigma rule detecting PowerShell Script Block (`4104`) remote download + Base64 decode / in-memory execution.
- [`detections/sigma/aws_s3_public_exposure_or_bpa_disabled.yml`](detections/sigma/aws_s3_public_exposure_or_bpa_disabled.yml) — Validated Sigma rule detecting AWS S3 Block Public Access removal or public `Principal: "*"` bucket policies/ACLs.
- [`detections/sigma/win_iso_dll_sideload_signed_binary.yml`](detections/sigma/win_iso_dll_sideload_signed_binary.yml) — Validated Sigma rule detecting unsigned DLL side-loading from mounted ISO/virtual drives or user-writable temp paths (`T1574.001`).
- [`detections/sigma/win_ransomware_rclone_comsvcs_recovery_wipe.yml`](detections/sigma/win_ransomware_rclone_comsvcs_recovery_wipe.yml) — Validated Sigma rule detecting `comsvcs.dll MiniDump`, renamed `rclone.exe` via `OriginalFileName`, recovery wiping, and `wevtutil cl Security` (`1102`).

## Base Layout

- `.github/workflows/` — CI validation & CodeQL security analysis workflows
- `.github/dependabot.yml` — Automated GitHub Actions dependency updates
- `incident-reports/` — Sanitized SOC L3/L4 incident walkthroughs & interview prep guides
- `detections/sigma/` — Validated Sigma detection rules
- `pyproject.toml` — Base Python project and test configuration
- `SECURITY.md` — Vulnerability reporting policy
