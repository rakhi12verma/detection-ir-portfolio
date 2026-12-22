# Interview Preparation Guide: `INC-2026-0142` (Fileless PowerShell via Phishing)

Companion speaking guide for [`inc-2026-0142-fileless-powershell-phishing.md`](inc-2026-0142-fileless-powershell-phishing.md). Built for **SOC Tier 3/4, Senior Incident Responder, and Detection Engineer** interviews — especially in regulated **financial services** environments.

> [!NOTE]
> **How to Frame Synthetic vs. Real Experience:** Never pretend synthetic IOCs/hostnames (`FIN-LAP-0241`, `198.51.100[.]25`, `j.smith`) are real customer telemetry. Say: *"I've anonymized the details into a sanitized walkthrough of how I investigate a P1 fileless PowerShell phishing incident end-to-end across CrowdStrike Falcon, Splunk, Proofpoint, and network/identity telemetry."* Interviewers respect confidentiality and discipline!

---

## 1. Exact Interview Briefings (Pick Your Length)

### A. 20-Second Opening Hook (If They Say *"Briefly tell me about a recent case"*)
> "A Finance laptop (`FIN-LAP-0241`) triggered a High CrowdStrike alert after an invoice phishing email led `WINWORD.EXE` to spawn obfuscated PowerShell that fetched a Base64-encoded payload into memory over HTTPS and tried `HKCU` Run-key persistence. I correlated Falcon, Proofpoint, Splunk (Windows/PowerShell/Sysmon), network, and identity logs, ruled out LSASS dumping, WMI persistence, and lateral movement, isolated without rebooting to protect RAM, purged mailboxes, rotated credentials, hunted fleet-wide, recommended a reimage, and shipped Sigma/IOA detections."

### B. 60-Second Executive Brief (For Hiring Managers / CISOs)
> "A Finance user received an invoice-themed phishing email (`MSG-8F32A91`) that Proofpoint initially delivered before retrospectively flipping to malicious. Shortly after user interaction, CrowdStrike Falcon raised a High-severity alert (`ldt-2026-00142`) for `WINWORD.EXE` spawning an obfuscated `powershell.exe` process making an outbound HTTPS call to an uncategorized domain (`198.51.100[.]25:443`). I correlated Falcon (`ProcessRollup2`, `NetworkConnectIP4`, `AsepValueUpdate`) with Splunk Windows/PowerShell (`4688`, `4104`, `4103`, `400/403`), Sysmon (`3`, `10`, `13`, `15`, `19–21`, `22`), Proofpoint TAP, Proxy/Firewall/DNS, and AD/Entra auth logs. I proved initial access, confirmed a Base64-decoded WebClient loader and an `HKCU` Run-key persistence attempt, and ruled out LSASS dumping, WMI persistence, and lateral movement from available logs. Before rebooting, we preserved volatile evidence, network-isolated the laptop via Falcon, purged campaign emails via Proofpoint TRAP/CLEAR, revoked user sessions and reset credentials, blocked IOCs at the perimeter, hunted fleet-wide, recommended a reimage, and shipped behavioral Sigma/Splunk/IOA detections plus ASR and macro-blocking recommendations."

### C. One-Line Timeline Anchor (Memorize Cold)
```text
09:00 Email Delivered → 09:05:41 URL Click (verify MotW!) → 09:06:03 WINWORD→PS (4688/3104→4820)
→ 09:06:08 WebClient+B64 (4104) → 09:06:12 DNS (Sysmon 22) → 09:06:15 GET /payload 200 OK 18.6KB (Sysmon 3/Proxy)
→ 09:07:02 HKCU Run Updater (Sysmon 13) → 09:12:30 Triage → 09:20 Isolate, Purge, Revoke, Hunt, Reimage
```

---

## 2. The 3-Minute STAR Walkthrough

- **Situation:** High-severity CrowdStrike detection (`ldt-2026-00142`) on a Finance Windows 11 laptop (`FIN-LAP-0241`) for `WINWORD.EXE` spawning obfuscated `powershell.exe` reaching out over TCP/443 to `198.51.100[.]25`.
- **Task:** Confirm whether this was a true positive or benign Finance macro, prove initial access, scope blast radius and lateral movement, preserve evidence, contain/eradicate cleanly without hurting Finance operations, and prevent recurrence.
- **Action:**
  1. **EDR Triage (Falcon):** Reviewed process tree, prevention mode, sensor health, LogScale queries (`ProcessRollup2`, `NetworkConnectIP4`, `DnsRequest`, `AsepValueUpdate`), and ran read-only **RTR** triage after isolation.
  2. **Initial Access (Proofpoint ATP/TAP):** Traced `MSG-8F32A91`, verified SPF/DKIM/DMARC, confirmed `clicksPermitted` and retrospective verdict flip to Malicious, and scoped all other recipients/clickers.
  3. **Deep Host Telemetry (Splunk):** Correlated `4688` (validating interactive `SubjectLogonId`), reconstructed multi-part PowerShell `4104` script blocks (`WebClient.DownloadString` + `FromBase64String`), checked `4103` & `400/403` (ruling out PS v2 downgrade), Defender/AMSI (`1116/1117/5001`), and Sysmon (`1/3/7/8/10/11/13/15/19–21/22/23`).
  4. **Network & Identity:** Validated Proxy (`GET /payload`, `HTTP 200`, `18.6 KB`, *Newly Observed*), Firewall (`ALLOW` TCP/443), DNS, Zeek/JA3, and AD/Entra sign-ins (`4624/4648/4769`, `SigninLogs`, `AADNonInteractiveUserSignInLogs`) for token replay or lateral movement.
  5. **Containment & Eradication:** Preserved volatile state first, isolated host in Falcon, purged mailboxes, revoked tokens/reset creds, blocked IOCs, hunted fleet-wide (`tstats` + Falcon CQL), and recommended full reimage.
  6. **Detection & Hardening:** Created Sigma + Splunk + IOA rules and proposed ASR, macro-from-internet blocking, CLM, PS v2 removal, and Newly Observed Domain proxy controls.
- **Result:** Contained within ~14 minutes from detection (`MTTD ~6.5 min`, `MTTC ~14 min`), zero confirmed lateral movement or credential theft observed, Finance user restored on a clean laptop, and reusable detections deployed.

---

## 3. Crisp Revision Sheet — Event IDs, Sysmon IDs & Other Logs Checked

> *Scan this single section 10 minutes before any interview to recall every ID, log plane, and **why** you checked it.*

### A. Windows Security, PowerShell & Defender Event IDs

| Event ID | Log Channel | What It Tells You | Role / Finding in `INC-2026-0142` |
| :--- | :--- | :--- | :--- |
| **`4688`** | Security | Process creation *(PID in **hex**, e.g., `0x12D4`)* | **HIT:** `WINWORD.EXE` → `powershell.exe` (`-nop -w hidden -ep bypass -enc`) |
| **`4624` / `4625`** | Security | Successful / failed logon (`Type 2` interactive, `3` network, `10` RDP) | Verified `j.smith` interactive `SubjectLogonId` (NOT `0x3E7` SYSTEM!) |
| **`4634` / `4648`** | Security | Logoff / explicit credentials used | Checked post-`09:06` anomalies & lateral auth (**none observed**) |
| **`4672`** | Security | Special privileges assigned at logon | Ruled out unexpected admin privilege elevation |
| **`4698` / `4702`** | Security | Scheduled Task created / updated | Persistence negative check (**none observed**) |
| **`4768` / `4769` / `4776`** | Security | Kerberos TGT / TGS (watch `0x17` RC4!) / NTLM auth | Lateral movement / Kerberoasting check (**none observed**) |
| **`7045`** | System | New Windows service installed | Persistence / PsExec check (**none observed**) |
| **`1102` / `104`** | Security / System | Audit / System event log cleared | Anti-forensics / tampering check (**none observed**) |
| **`4104`** | PS Operational | **Script Block Logging** *(auto-deobfuscated!)* | **HIT:** `WebClient.DownloadString` + `FromBase64String` *(join by `ScriptBlockId` + `MessageNumber`)* |
| **`4103`** | PS Operational | Module / pipeline execution logging | **HIT:** `WebClient` module & parameter context |
| **`400` / `403` / `800`** | PS Operational / Classic | Engine start / stop + **`EngineVersion`** | Session window + **PS v2 downgrade check** (`v2.0` bypasses `4104` & AMSI!) |
| **`1116` / `1117` / `1118`** | Defender / AMSI | Malware / script detected / action taken | Checked whether AMSI/Defender flagged or missed the loader |
| **`5001` / `5007`** | Defender | Real-time protection disabled / config changed | Defense-evasion check (**no tampering observed**) |

### B. Sysmon Event IDs (Quick Memory Table)

| Sysmon ID | Event Name | Why You Check It | `INC-2026-0142` Status |
| :--- | :--- | :--- | :--- |
| **`1`** | Process Creation | Decimal PID + unique `ProcessGuid`, hashes, `ParentCommandLine` | **HIT:** `WINWORD.EXE` → `powershell.exe` (`4820`) |
| **`3`** | Network Connection | Exact process→IP:port attribution | **HIT:** `powershell.exe` → `198.51.100[.]25:443` (`09:06:15`) |
| **`7`** | Image / DLL Loaded | Unsigned / temp-path DLL or `.NET` side-loading | Checked unexpected modules loaded by `powershell.exe` |
| **`8`** | CreateRemoteThread | Cross-process injection (e.g., into `explorer.exe`) | Negative check (**none observed**; cross-check Falcon) |
| **`10`** | Process Access | Credential dumping targeting **`lsass.exe`** | **Negative:** no suspicious LSASS access observed |
| **`11`** | File Create | Where `.docm` / `Updater.exe` hit disk (`Downloads\` vs `Content.Outlook\`) | Verify dropper staging & `.docm` save location |
| **`12 / 13 / 14`** | Registry Create / Set / Rename | Persistence keys (`Run`, `RunOnce`, `Winlogon`) | **HIT (EID `13`):** `HKCU\...\Run\Updater` → `Updater.exe` (`09:07:02`) |
| **`15`** | FileCreateStreamHash | **Mark-of-the-Web (`Zone.Identifier`)** `HostUrl`/`ReferrerUrl` | **Proves** if `.docm` came from `/verify` URL vs. Outlook! |
| **`17 / 18`** | Named Pipe Create / Connect | C2 framework indicators (e.g., Cobalt Strike pipes) | Negative check (**none observed**) |
| **`19 / 20 / 21`** | WMI Filter / Consumer / Binding | Fileless WMI event subscription persistence | **Negative:** no WMI persistence observed |
| **`22`** | DNS Query | Ties domain lookup to exact `Image` + `ProcessId` | **HIT:** `powershell.exe` → `invoice-review-example[.]com` (`09:06:12`) |
| **`23 / 26`** | File Delete (Archived / Detected) | Anti-forensics (attacker deleted dropper/lure) | Verify whether `Updater.exe` or `.docm` existed transiently |

### C. Every Other Log Source I Checked & WHY

| Tool / Log Source | Key Streams / Tables | Why I Checked It (1-Line Purpose) |
| :--- | :--- | :--- |
| **CrowdStrike Falcon (EDR / CQL / RTR)** | `ProcessRollup2`, `NetworkConnectIP4`, `DnsRequest`, `AsepValueUpdate`, `ScriptControlScanTelemetry`, `ProcessInjected`, **RTR** | Confirm process tree, sensor health, *Detect vs Prevent* mode, fleet IOC sweep, isolate & pull read-only live artifacts **before** reboot |
| **Proofpoint ATP / TAP** *(equiv: MDO KQL)* | Smart Search, `clicksPermitted`, `messagesDelivered`, TRAP/CLEAR *(MDO: `EmailEvents`, `UrlClickEvents`, `EmailAttachmentInfo`)* | **Prove initial access**, SPF/DKIM/DMARC, retrospective verdict flip, scope all other recipients/clickers & purge mailboxes |
| **Proxy / SWG** *(Zscaler / Blue Coat)* | HTTP/HTTPS access, `http_status`, `user_agent`, `bytes_in/out`, `category`, `ssl_decrypted` | Confirm `GET /payload` (`200`, `18.6 KB`, *Newly Observed*), check non-browser User-Agent, TLS inspection & beacon jitter |
| **Next-Gen Firewall (NGFW)** | Rule name, `action`, `session_id`, bytes, east-west ports | Explain *why* TCP/443 passed (policy/TI gap, not "broken FW") + hunt lateral SMB `445`, WinRM `5985/5986`, RDP `3389` |
| **Core DNS** *(Infoblox / BIND)* | `query`, `query_type`, `response_code`, `answers`, `ttl` | Correlate resolver timeline with Sysmon `22` & check DGA/other newly registered domains |
| **NDR / Zeek & PCAP** | `conn.log`, `dns.log`, `ssl.log` (**JA3/JA3S**), `tshark` | Network visibility & TLS fingerprinting **even when TLS decryption is off** |
| **AD / Entra ID / VPN / DHCP** | `4624/4648/4769`, `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `AuditLogs`, DHCP lease | Confirm `10.20.14.25` belonged to `j.smith` + catch **cookie/token replay**, MFA changes, or OAuth abuse (*no LSASS needed!*) |
| **Threat Intel & Sandbox** | VirusTotal, URLScan, MISP, Falcon/Joe Sandbox (`olevba`) | Domain age, passive DNS, ASN, macro/payload deobfuscation — **never** browse live phishing links from corp host |
| **DFIR / Memory Forensics** | **Velociraptor / KAPE** (Prefetch, Amcache, Shimcache, SRUM, `ConsoleHost_history.txt`, Browser History) + **Volatility 3** (`malfind`, `netscan`) | Recover **fileless stage-2 payload from RAM** and confirm URL-download vs. Outlook-attachment execution |

### D. 5-Second Memory Hooks (Never Mix These Up!)

| Concept | Crisp Hook to Remember |
| :--- | :--- |
| **PID Correlation** | `4688` = **Hex** (`0x12D4`) · Sysmon/`4104` = **Decimal** (`4820` + `ProcessGuid`) · Falcon = **64-bit `ContextProcessId`** (OS PID in `RawProcessId`) |
| **`0x3E7` Trap** | `0x3E7` = **`LOCAL SYSTEM`** — regular user `j.smith` must match an interactive `4624` Type `2`/`10` logon ID! |
| **`HKCU` vs `HKLM`** | Standard Finance user has **no local admin**, so persistence writes to **`HKCU\...\Run`**, not `HKLM` |
| **Fileless vs Hybrid** | Stage-2 `WebClient`+`FromBase64String` ran **in RAM** (fileless); Run key → `Updater.exe` = **hybrid** persistence attempt |
| **6 Defense Layers** | `Proofpoint` → `Macro/ASR` → `AV/AMSI` → `Falcon IOA` → `Proxy/DNS` → `NGFW` |

### E. Queries I Used & Their Exact Purpose (Quick Revision List)

| # | Tool | Compact Query (Copy / Revise Cold) | Purpose (Why I Ran It) |
| :--- | :--- | :--- | :--- |
| **1** | **Falcon CQL** | `#event_simpleName=ProcessRollup2 ComputerName="FIN-LAP-0241" \| ImageFileName=/(powershell\|pwsh\|cmd\|mshta\|wscript\|cscript\|rundll32)\.exe/i` | Pull full parent→child process tree, `CommandLine`, SHA256, `TargetProcessId` & `RawProcessId` |
| **2** | **Falcon CQL** | `#event_simpleName=/(NetworkConnectIP4\|DnsRequest)/ ComputerName="FIN-LAP-0241" \| (RemoteAddressIP4="198.51.100.25" OR DomainName=/invoice-review-example\.com/i)` | Tie outbound HTTPS & DNS lookup directly to `powershell.exe` via `ContextProcessId` |
| **3** | **Falcon CQL** | `#event_simpleName=/(AsepValueUpdate\|RegGenericValueUpdate)/ ComputerName="FIN-LAP-0241" \| RegObjectName=/CurrentVersion\\(Run\|RunOnce)/i` | Detect `HKCU\...\Run\Updater` persistence modification on the endpoint |
| **4** | **Falcon CQL** | `#event_simpleName=/(ScriptControlScanTelemetry\|ReflectiveDotNetModuleLoad\|ProcessInjected)/ ComputerName="FIN-LAP-0241"` | Check in-memory injection, reflective `.NET` loads & AMSI script scans |
| **5** | **Falcon CQL** | `(#event_simpleName=DnsRequest DomainName=/invoice-review-example\.com/i) OR (#event_simpleName=NetworkConnectIP4 RemoteAddressIP4="198.51.100.25") \| groupBy([ComputerName, #event_simpleName])` | **Fleet-wide IOC hunt** — check if any other endpoint contacted the attacker |
| **6** | **Proofpoint (SPL)** | `index=proofpoint ("MSG-8F32A91" OR "vendor-example.com" OR "invoice-review-example.com" OR "Invoice_December.docm") \| stats values(recipient) values(action) values(threatStatus) by sender subject` | Prove initial access, retrospective Malicious verdict flip, & scope all other recipients/clickers |
| **7** | **Splunk (`4688`)** | `index=windows EventCode=4688 Computer="FIN-LAP-0241" \| eval pid_dec=tonumber(replace(ProcessId,"^0x",""),16) \| table _time SubjectUserName SubjectLogonId NewProcessName CreatorProcessName pid_dec Process_Command_Line` | Confirm `WINWORD.EXE` → `powershell.exe`, convert hex PID→dec, & validate interactive `SubjectLogonId` |
| **8** | **Splunk (`4104`)** | `index=windows EventCode=4104 Computer="FIN-LAP-0241" \| sort 0 ScriptBlockId MessageNumber \| stats list(ScriptBlockText) as FullScript by ProcessID ScriptBlockId \| where match(FullScript,"(?i)(WebClient\|DownloadString\|FromBase64String\|IEX)")` | Reassemble fragmented script blocks & prove remote download + Base64 decode in RAM |
| **9** | **Splunk (`400/403/1116/5001`)** | `index=windows Computer="FIN-LAP-0241" EventCode IN (400,403,800,1116,1117,5001,5007,4698,7045,1102)` | Check **PS v2 downgrade** (`EngineVersion=2.0`), Defender/AMSI tamper, scheduled tasks, services & log clears |
| **10** | **Sysmon (`1/11/15/23`)** | `index=sysmon EventCode IN (1,11,15,23,26) Computer="FIN-LAP-0241" \| table _time EventCode Image ProcessGuid TargetFilename Contents Hash` | Track dropped files, deleted artifacts & **`Zone.Identifier` MotW** (URL download vs. Outlook attachment!) |
| **11** | **Sysmon (`3/22`)** | `index=sysmon EventCode IN (3,22) Computer="FIN-LAP-0241" (Image="*powershell*" OR DestinationIp="198.51.100.25" OR QueryName="*invoice-review-example*")` | Link exact `powershell.exe` `ProcessGuid` to DNS resolution (`09:06:12`) & TCP/443 (`09:06:15`) |
| **12** | **Sysmon (`13` / `10` / `19–21`)** | `index=sysmon Computer="FIN-LAP-0241" ((EventCode=13 TargetObject="*CurrentVersion\\Run*") OR (EventCode=10 TargetImage="*\\lsass.exe") OR EventCode IN (19,20,21))` | Confirm Run-key persistence (`13`) & run negative checks for LSASS dump (`10`) & WMI (`19–21`) |
| **13** | **Proxy / FW / DNS** | `index=proxy src_ip="10.20.14.25" url="*invoice-review-example.com*"` · `index=firewall src_ip="10.20.14.25" dest_ip="198.51.100.25"` · `index=dns src_ip="10.20.14.25" query="*invoice-review-example*"` | Verify `GET /payload` (`200`, `18.6 KB`, *Newly Observed*), TLS decryption status, `ALLOW` rule & DNS TTL |
| **14** | **Zeek / `tshark`** | `index=zeek ("10.20.14.25" "198.51.100.25") \| table _time server_name ja3 ja3s orig_bytes resp_bytes` · `tshark -r cap.pcap -Y "ip.addr==198.51.100.25 \|\| dns.qry.name contains \"invoice-review-example\""` | Fingerprint TLS (`JA3/JA3S`) & inspect DNS/SNI **even when TLS decryption is disabled** |
| **15** | **AD / Entra ID** | `index=windows EventCode IN (4624,4625,4648,4768,4769,4776) TargetUserName="j.smith"` · KQL: `SigninLogs \| where UserPrincipalName =~ "j.smith@company.example"` | Confirm session attribution & rule out **token replay** / anomalous sign-in / Kerberoasting |
| **16** | **Splunk `tstats` (Fleet)** | `\| tstats summariesonly=true count values(Processes.process) from datamodel=Endpoint.Processes where Processes.parent_process_name IN ("WINWORD.EXE","EXCEL.EXE") AND Processes.process_name IN ("powershell.exe","cmd.exe","mshta.exe") by Processes.dest` | Fast **enterprise-wide 14–30d hunt** for Office→LOLBin across all endpoints without `join` overhead |

*(Full copy-paste versions with all fields live in [`inc-2026-0142-fileless-powershell-phishing.md`](inc-2026-0142-fileless-powershell-phishing.md).)*

---

## 4. Top 19 Tough SOC L3/L4 Interview Questions & Crisp Answers

### Q1. "How did you prove it wasn't just a benign Finance Excel/Word macro?"
- Word spawning obfuscated `powershell.exe` is rare for invoice viewing; **five converging signals** eliminated benign macro: (1) retrospective malicious Proofpoint verdict on the lure, (2) `4104` script block showing `WebClient.DownloadString` + `FromBase64String`, (3) outbound HTTPS to a *Newly Observed / Uncategorized* domain returning `18.6 KB`, (4) unauthorized `HKCU\...\Run\Updater` persistence pointing to `AppData\Roaming`, and (5) no approved IT change/business justification from `j.smith`.

### Q2. "If it's 'fileless' malware, why is there an `Updater.exe` in the Run key?"
- Modern intrusions are **hybrid**: initial execution and payload decoding occurred **in memory** via PowerShell (`WebClient` + `FromBase64String`), which is why signature AV didn't catch a PE on disk at execution time. The Run key referencing `Updater.exe` represents a **disk-backed persistence attempt** in stage 2. Calling out this distinction demonstrates accuracy instead of buzzword usage.

### Q3. "Why didn't you reboot or kill the laptop immediately when you saw the alert?"
- Rebooting destroys **volatile memory** where a fileless payload lives (preventing Volatility 3 `malfind` recovery and live socket correlation) and disrupts active DFIR collection. **Falcon Network Containment** cuts C2/lateral traffic while keeping the machine alive for read-only RTR triage and memory capture.

### Q4. "You say there was a URL click at `09:05:41` and `WINWORD.EXE` spawned PowerShell at `09:06:03`. How do you actually prove the two are linked?"
- Don't hand-wave it — clicking an `https://` URL opens a **browser**, not Word! Walk through the 3 possibilities (**Scenario A:** URL served `.docm` or HTML-smuggled it into `Downloads\`; **Scenario B:** parallel dual-delivery lure where user clicked `/verify` then opened the attached `.docm` from Outlook; **Scenario C:** `ms-word:ofe|u|...` Office URI handler). Prove which occurred using **Sysmon `15` (`Zone.Identifier` / MotW `HostUrl` & `ReferrerUrl`)**, **Sysmon `11` (`Downloads\` vs `Content.Outlook\`)**, **browser download history + proxy logs**, and **`WINWORD.EXE`'s parent process and command line** (`msedge.exe`/`explorer.exe` vs `OUTLOOK.EXE`).

### Q4b. "What exactly was inside the PowerShell command line and decoded `4104` script block?"
- **Outer command line (`4688`/Falcon):** `powershell.exe -nop -w hidden -ep bypass -enc <base64>` (decode offline as **UTF-16LE**, never run it!).
- **Inner decoded `4104` script block:** optional `Start-Sleep`/host recon, remote download cradle (`WebClient.DownloadString` or `iwr`/`irm`/`HttpClient`), `FromBase64String` into RAM, conceptual in-memory execution (`IEX`, `Reflection.Assembly::Load`, or Win32 memory allocation), and `Set-ItemProperty` writing `HKCU:\...\Run\Updater` (**`HKCU`, not `HKLM`**, because `j.smith` lacks local admin!). Also watch for obfuscation (string splitting, backticks, `-f` format strings) and AMSI/ETW tamper strings.

### Q5. "How do you correlate PIDs accurately across Windows `4688`, Sysmon, and CrowdStrike Falcon?"
- Windows `4688` reports PIDs in **hexadecimal** (e.g., `0x12d4` = `4820`).
- Sysmon and PowerShell `4104` report PIDs in **decimal** (`4820`), and Sysmon adds a unique `ProcessGuid` to avoid PID reuse collisions.
- CrowdStrike uses a globally unique 64-bit `TargetProcessId` / `ContextProcessId`, storing the OS PID in `RawProcessId`. Always join on `ProcessGuid` (Sysmon) or `ContextProcessId` (Falcon), plus host + timestamp window!

### Q6. "What's wrong with blindly trusting `SubjectLogonId: 0x3E7` under user `j.smith`?"
- **`0x3E7` is `LOCAL SYSTEM`!** For an interactive user launching Word, `SubjectLogonId` must correlate to `EventCode=4624` (`LogonType` `2` or `10`) for `j.smith`. Seeing `0x3E7` on a user-context Office launch would signal privilege escalation, service-account abuse, or corrupted/spoofed test data.

### Q7. "What if the attacker bypassed PowerShell `4104` Script Block Logging and AMSI?"
- Mention three checks: (1) **PowerShell v2 downgrade** — check `EventCode=400` for `EngineVersion=2.0` (v2 lacks AMSI and 4104!); (2) **AMSI bypass strings** in `4104`/`4103` or Falcon `ScriptControlScanTelemetry` (`amsiInitFailed`, `AmsiUtils`, patching `AmsiScanBuffer`); (3) **Alternative execution engines** (`System.Management.Automation.dll` loaded via unmanaged PowerShell / `rundll32` / `mshta` / C# binary) — caught via Sysmon `7` / Falcon `ModuleLoad` and `ReflectiveDotNetModuleLoad`.

### Q8. "Did the attacker dump LSASS or move laterally? How do you know?"
- **Only claim what the telemetry supports.** Sysmon `10` targeting `lsass.exe` and `19–21` (WMI subscriptions) returned **no matching events**. However, absence of Sysmon evidence ≠ proof of total absence — cross-check **Falcon credential-theft detections**, **AD `4624`/`4648`/`4769`**, **Entra `SigninLogs`/`AADNonInteractiveUserSignInLogs`** (cookie/token theft doesn't touch LSASS!), and **Firewall east-west `445/5985/3389`**.

### Q9. "Why didn't Proofpoint, AV, CrowdStrike, or the Firewall stop this?"
- Frame it as **defense-in-depth timing & visibility gaps**, not tool bashing:
  - **Proofpoint:** zero-hour domain reputation lag (delivered clean, later flipped malicious).
  - **AV:** signature engines miss fileless/in-memory loaders.
  - **Falcon:** policy mode (*Detect* vs *Prevent*) or macro-behavior scoring threshold.
  - **Proxy:** *Newly Observed / Uncategorized* domains permitted; check TLS inspection.
  - **NGFW:** standard outbound TCP/443 rule without TI EDL match for a fresh IP.

### Q10. "HTTP `200` with `18,600` bytes received — how do you confirm it wasn't just a 404 HTML page or block page?"
- Verify `content_type`, `http_status`, `bytes_in` baseline, TLS decryption / proxy inspection payload hash (if enabled), Falcon `ScriptControlScanTelemetry` / memory dump (`malfind`), and **sandbox detonation** of the URL/payload in an isolated environment (never from a corporate workstation).

### Q11. "How did you scope whether other users were compromised?"
- **4-axis sweep:** (1) Proofpoint campaign search for same sender/subject/URL/attachment SHA256 + `clicksPermitted`; (2) Falcon LogScale fleet hunt for domain, IP, `Updater.exe`, `FromBase64String`; (3) Splunk `tstats` across `Endpoint.Processes` (Office→LOLBin) & `Web` data models (14–30 days lookback); (4) AD/Entra sign-ins & NGFW east-west flows from `10.20.14.25`.

### Q12. "Why recommend a full reimage instead of just deleting the Run key and running an AV scan?"
- Once arbitrary code executes in memory and writes persistence, you cannot have 100% assurance no secondary implant, DLL search-order hijack, or hidden scheduled task remains. In banking/Finance, **golden-image reimage** after forensic artifact collection is cheaper and safer than risking a sleeper backdoor.

### Q13. "How do you balance containment urgency with Finance business continuity?"
- Notify Finance manager & IR Lead early; **network-isolate** the laptop (don't blindly disable Finance-critical shared mailboxes or vendor payments without verifying); issue a **clean replacement laptop** quickly after resetting user credentials and verifying no mailbox forwarding/BEC rules exist; keep heightened monitoring for 14 days.

### Q14. "What if the user says they clicked 'Enable Content' out of panic — how do you handle communication?"
- Keep it **non-punitive and constructive**. Punishing users makes them hide mistakes and slows `MTTD`. Thank them for transparency, document the factual timeline, and feed the lure theme (*urgent invoice update*) into targeted Finance security awareness training.

### Q15. "Your Splunk query uses `join`. What would a senior engineer change for production?"
- Avoid `join` on high-volume indexes (50,000-row subsearch limit, memory overhead, timeout risk). Use **`tstats` on accelerated CIM Data Models**, **`stats` grouping by correlation key**, or **lookup-based enrichment / Risk-Based Alerting (RBA)** in Splunk ES!

### Q16. "How would you tune your new Office→PowerShell detection to avoid alert fatigue?"
- Never suppress `powershell.exe` or `winword.exe` broadly. Baseline for 7–14 days, then allowlist **specific approved add-ins/scripts by (Signer + FileHash + Exact CommandLine pattern + Host/Group)**, and use **Risk-Based Alerting (RBA)** — add risk points for `Office → PS`, `FromBase64String`, external network connection, and `HKCU Run` write, alerting when risk score crosses threshold!

### Q17. "Which identity checks matter *most* in modern phishing/fileless attacks in a cloud-hybrid bank?"
- Password reset alone **does not kill stolen refresh tokens or Kerberos TGTs**! Always: (1) revoke Entra ID refresh tokens (`Revoke-MgUserSignInSession`), (2) confirm no malicious MFA methods / inbox forwarding rules / OAuth consents (`AuditLogs`, `CloudAppEvents`), (3) force KRBTGT/Kerberos ticket expiry considerations if domain compromise is ever suspected (for single-host user reset, standard password reset invalidates future auths, while noting Kerberos lifetime window).

### Q18. "How would your workflow translate if the company uses Microsoft Defender / Sentinel instead of CrowdStrike / Splunk?"
- Same investigative methodology, different query layer: `DeviceProcessEvents` / `DeviceNetworkEvents` / `DeviceRegistryEvents` (MDE), `EmailEvents` / `UrlClickEvents` (MDO), `SigninLogs` (Entra ID), plus **Defender Live Response** instead of Falcon RTR and **Isolate Device** in MDE. Our repo even includes the ready KQL equivalents and CI-compiled Sigma → Kusto/SPL rules!

---

## 5. Red Flags / Interviewer Traps to Avoid

| Trap | Why Interviewers Dock Points | What To Say Instead |
| :--- | :--- | :--- |
| Claiming `0x3E7` is `j.smith`'s Logon ID | `0x3E7` = `LOCAL SYSTEM` | Verify `SubjectLogonId` against `EventCode=4624` (Type `2`/`10`) |
| Fabricating LSASS dumping / ransomware to sound dramatic | Senior IR values evidence over drama | State negative findings explicitly (*"not observed in available telemetry"*) |
| Saying "firewall failed" blindly | Standard outbound `TCP/443` rule worked as configured | Distinguish **policy gap / TI gap / TLS visibility gap** from malfunction |
| Skipping volatile memory before reboot | Wipes fileless payload in RAM | Isolate via EDR first; capture memory/RTR artifacts *before* kill/reimage |
| Using live URLs in notes / browsing phishing link directly | Unsafe OPSEC | Defang IOCs (`hxxps://`, `[.]`); detonate only in isolated sandbox |
| Running un-tuned `join` / broad exclusions in prod | Shows junior SIEM engineering | Prefer `tstats`, `stats`, RBA, and narrow signer/hash allowlists |

---

## 6. Quick Pre-Interview Checklist
- [ ] Recite the **1-line timeline anchor** (`09:00` → `09:05:41` → `09:06:03` → `09:06:08` → `09:06:12` → `09:06:15` → `09:07:02` → `09:12:30` / `09:20`).
- [ ] Recall the **4 hit Event IDs** + **3 hit Sysmon IDs** + **2 negative checks** cold (`4688`, `4104`, `4103`, `400/403`; Sysmon `1`, `3`, `13`, `22` + `15` MotW; negative: `10` LSASS, `19–21` WMI).
- [ ] Know **at least 2 exact queries** cold per tool: Falcon CQL (`ProcessRollup2`, `NetworkConnectIP4`), Splunk (`4104` script block, `tstats` Office→LOLBin), Sysmon (`3`, `13`, `22`), Proofpoint TAP.
- [ ] Practice the **20-second hook** and **60-second executive brief** aloud once without looking at notes.
- [ ] Be ready to whiteboard the **attack chain** and **6 defense-in-depth layers** (`Proofpoint → Macro/ASR → AV/AMSI → Falcon IOA → Proxy/DNS → NGFW`).
