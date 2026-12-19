# Detection Engineering, Threat Hunting, Incident Response & AI Security Lab

Personal hands-on security portfolio covering **Detection Engineering** (Sigma, YARA, YARA-L, KQL), **Threat Hunting**, **Incident Response**, **SOAR Automation**, and **AI/LLM Security**.

Labs and artifacts will be added incrementally as hands-on exercises are completed.

## Featured Incident Walkthroughs & Detections

- [`incident-reports/inc-2026-0142-fileless-powershell-phishing.md`](incident-reports/inc-2026-0142-fileless-powershell-phishing.md) — Complete P1 SOC L3/L4 walkthrough (synthetic reconstruction) covering **CrowdStrike Falcon (LogScale CQL & RTR)**, **Proofpoint ATP/TAP**, **Splunk (Windows `4688`, PowerShell `4104/4103/400/403`, Defender/AMSI, Sysmon `1–26`, `tstats`)**, **Proxy/FW/DNS/Zeek**, **AD/Entra ID**, **MDE KQL**, **DFIR/Volatility 3**, containment, root-cause gap analysis & detections.
- [`incident-reports/inc-2026-0142-interview-prep.md`](incident-reports/inc-2026-0142-interview-prep.md) — 60-second & 3-minute STAR pitches, 18 tough SOC L3/L4 Q&As, and interviewer traps to avoid.
- [`detections/sigma/win_ps_scriptblock_download_and_decode.yml`](detections/sigma/win_ps_scriptblock_download_and_decode.yml) — Validated Sigma rule detecting PowerShell Script Block (`4104`) remote download + Base64 decode / in-memory execution.

## Base Layout

- `.github/workflows/` — CI validation & CodeQL security analysis workflows
- `.github/dependabot.yml` — Automated GitHub Actions dependency updates
- `incident-reports/` — Sanitized SOC L3/L4 incident walkthroughs & interview prep guides
- `detections/sigma/` — Validated Sigma detection rules
- `pyproject.toml` — Base Python project and test configuration
- `SECURITY.md` — Vulnerability reporting policy
