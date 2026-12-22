# Detection Engineering, Threat Hunting, Incident Response & AI Security Lab

Personal hands-on security portfolio covering **Detection Engineering** (Sigma, YARA, YARA-L, KQL), **Threat Hunting**, **Incident Response**, **SOAR Automation**, and **AI/LLM Security**.

Labs and artifacts will be added incrementally as hands-on exercises are completed.

## Featured Incident Walkthroughs & Detections

- [`incident-reports/inc-2026-0142-fileless-powershell-phishing.md`](incident-reports/inc-2026-0142-fileless-powershell-phishing.md) — Complete P1 SOC L3/L4 walkthrough (synthetic reconstruction) covering **CrowdStrike Falcon (LogScale CQL & RTR)**, **Proofpoint ATP/TAP**, **Splunk (Windows `4688`, PowerShell `4104/4103/400/403`, Defender/AMSI, Sysmon `1–26`, `tstats`)**, **Proxy/FW/DNS/Zeek**, **AD/Entra ID**, **MDE KQL**, **DFIR/Volatility 3**, containment, root-cause gap analysis & detections.
- [`incident-reports/inc-2026-0142-interview-prep.md`](incident-reports/inc-2026-0142-interview-prep.md) — 20-sec/60-sec briefings, 3-minute STAR pitch, Windows/Sysmon/Log-Source/16-Query revision tables, 19 tough SOC L3/L4 Q&As, and interviewer traps to avoid.
- [`incident-reports/cld-01-public-s3-bucket-exposure.md`](incident-reports/cld-01-public-s3-bucket-exposure.md) — Complete Cloud IR walkthrough (`Medium → High`, synthetic reconstruction) for a **publicly exposed S3 bucket** covering **AWS Config, Security Hub, Macie, CloudTrail (`jq`/Splunk), S3 Server Access Logs vs. Data Events (Athena SQL), IAM Access Analyzer**, Azure/GCP equivalents, containment & SCP/Terraform CI hardening.
- [`incident-reports/cld-01-interview-prep.md`](incident-reports/cld-01-interview-prep.md) — First-person 20-sec/60-sec briefings, 3-minute STAR walkthrough, CloudTrail/S3 API & 9-query revision tables, 10 tough Cloud IR Q&As, and red-flag traps.
- [`detections/sigma/win_ps_scriptblock_download_and_decode.yml`](detections/sigma/win_ps_scriptblock_download_and_decode.yml) — Validated Sigma rule detecting PowerShell Script Block (`4104`) remote download + Base64 decode / in-memory execution.
- [`detections/sigma/aws_s3_public_exposure_or_bpa_disabled.yml`](detections/sigma/aws_s3_public_exposure_or_bpa_disabled.yml) — Validated Sigma rule detecting AWS S3 Block Public Access removal or public `Principal: "*"` bucket policies/ACLs.

## Base Layout

- `.github/workflows/` — CI validation & CodeQL security analysis workflows
- `.github/dependabot.yml` — Automated GitHub Actions dependency updates
- `incident-reports/` — Sanitized SOC L3/L4 incident walkthroughs & interview prep guides
- `detections/sigma/` — Validated Sigma detection rules
- `pyproject.toml` — Base Python project and test configuration
- `SECURITY.md` — Vulnerability reporting policy
