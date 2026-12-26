# Interview Preparation Guide: `INC-2026-0512` (Dual Ransomware Scenarios — Non-Word, Non-PowerShell)

Companion speaking & fast-revision guide for [`inc-2026-0512-ransomware-dual-scenario.md`](inc-2026-0512-ransomware-dual-scenario.md). Built for **SOC Tier 3/4, Senior Incident Responder, and Lead IR / Incident Commander** interviews.

> [!NOTE]
> **Honest Framing Tip:** Present these as sanitized, representative P1 walkthroughs: *"Here is how my end-to-end investigation, containment, and escalation differ between a normal user laptop and critical production servers—using non-macro real-world chains."* Never invent real employer ticket IDs, ransom amounts, or client names.

---

## 1. Spoken Openings (Pick Your Length)

### A. Scenario A — Normal User Laptop (`FIN-LAP-0388`, 30 Seconds)
> "CrowdStrike Falcon raised a Critical alert on a Finance laptop (`FIN-LAP-0388`) for `vssadmin delete shadows` followed by rapid `.locked` file renames. Instead of a phishing macro, initial access was an **SEO-poisoned fake PDF utility (`TaxPDF_Pro.iso`)**: mounting the `.iso` bypassed classic MotW prompts, and signed `E:\TaxPDF.exe` **DLL side-loaded** an unsigned `E:\version.dll`. Interestingly, `vssadmin` **failed with Access Denied** because `a.sharma` was a standard user—proving no admin escalation—yet standard rights were still enough to encrypt her profile and sync 12 `.locked` files to OneDrive. I isolated the laptop in Falcon **without rebooting**, confirmed zero mapped SMB share encryption, preserved artifacts via RTR, swept the fleet, reset creds/revoked tokens, rolled back OneDrive Version History, reimaged, and issued a clean loaner within 2 hours."

### B. Scenario B — Critical Prod Servers (`PAY-APP-004` & `DB-SETTLE-001`, 60 Seconds)
> "CrowdStrike alerted on simultaneous shadow-copy deletion, `wbadmin`/`bcdedit` recovery wipes, `MSSQLSERVER`/`VeeamBackupSvc` stops, and `wevtutil cl Security` across two production settlement servers—right as APM fired `HTTP 503`. I immediately declared a **P1 War Room** with CISO, Legal, PR, BCP/DR, Infra, and DBAs, **severed backup-repository access FIRST** to protect immutable copies, isolated both hosts **without pulling power**, and blocked east-west `445/3389/5985`. Tracing **4 days backwards** revealed an unpatched edge SSL-VPN CVE (`VPN-GW-01`), compromised `svc_deploy` creds, **signed `rundll32 comsvcs.dll, MiniDump` LSASS theft**, and `PsExec` (`PSEXESVC`) lateral detonation. A mandatory **30-day double-extortion hunt** found `18 GB` staged via `7z.exe` and exfiltrated via a **renamed `rclone.exe` (`svchost_upd.exe`)**—immediately escalating Legal/CERT-In 6-hour breach reporting. We audited `DC01` (`4662` DCSync, `5136/5137` GPO), kept ransom calls strictly with Execs/Legal/Insurer, validated clean backups in an isolated clean room, and restored in strict dependency order: **`AD → VPN → DB → App`**."

### C. One-Line Timeline Anchors (Memorize Cold)
```text
Scenario A: 10:12 SEO Ad → TaxPDF_Pro.iso (Sysmon 15) → 10:13 VHDMP E:\ → Signed TaxPDF.exe + Unsigned version.dll (Sysmon 7)
            → HKCU Run + C2 (198.51.100[.]74) → vssadmin FAIL (Access Denied!) → .locked + 12 OneDrive → Isolate, Rollback, Reimage

Scenario B: Day 1 VPN-GW-01 CVE (svc_deploy) → Day 2 RDP + nltest + comsvcs.dll LSASS (Sysmon 10)
            → Day 3 7z 18GB + renamed rclone.exe (svchost_upd.exe) exfil → Day 4 PsExec (7045) + net stop + VSS/1102 + .enc + 503
```

---

## 2. 10-Second Side-by-Side Cheat Sheet

| Dimension | `FIN-LAP-0388` (User Laptop) | `PAY-APP-004` / `DB-SETTLE-001` (Critical Servers) |
| :--- | :--- | :--- |
| **Initial Access** | SEO ad → `TaxPDF_Pro.iso` download | Unpatched `VPN-GW-01` CVE → `svc_deploy` creds |
| **Execution Trick** | **DLL Side-Loading** (signed `TaxPDF.exe` + unsigned `E:\version.dll`) | **`comsvcs.dll` LSASS dump** + **`PsExec` (`PSEXESVC`)** |
| **Privilege Level** | Medium (standard user) → `vssadmin` **failed!** | `SYSTEM` / `svc_sqladmin` → `vssadmin` **succeeded!** |
| **Persistence / Anti-DFIR** | `HKCU\...\Run\TaxUpdater` | `wevtutil cl Security` (`1102`) + deleted `d.dmp` / `temp.7z` |
| **Exfiltration?** | No external exfil (12 OneDrive `.locked` syncs) | **YES — `18 GB` via renamed `rclone.exe` (`svchost_upd.exe`)** |
| **Top Log Hits** | `VHDMP 1`, Sysmon `7/11/13/15/22`, `CloudAppEvents` | VPN logs, Sysmon `10/23`, EID `7045/5145/1102`, `OriginalFileName` |
| **Recovery** | Reimage + loaner (~2 hrs) + OneDrive Version History | Clean-room restore (`AD → VPN → DB → App`) + CERT-In 6-hr clock |

---

## 3. Crisp Revision Sheet — Event IDs, Sysmon IDs & Queries

### A. Key Windows & Specialized Event IDs

| Event ID | Channel | Why You Check It | Status (A vs. B) |
| :--- | :--- | :--- | :--- |
| **`VHDMP 1`** | `VHDMP/Operational` | Proves `.iso`/`.vhd` virtual drive mount | **A: HIT (`E:\` mounted)** |
| **`4624`** | Security | Logon type (`2` interactive, `3` network, `10` RDP) | **A:** Type `2` · **B:** Type `10` RDP & Type `3` SMB |
| **`4688`** | Security | Process creation (PID in **hex**) | **A:** `vssadmin` fail · **B:** `nltest`, `net`, `vssadmin`, `wbadmin` |
| **`5145` / `4663`** | Security | SMB share / file-object access | **A:** `0` Finance share hits · **B:** `ADMIN$` lateral copy |
| **`7045`** | System | New service installed (`PSEXESVC`) | **A:** Negative · **B: HIT (`PSEXESVC.exe`)** |
| **`4662`** | Security (DC) | **DCSync** GUIDs (`1131f6aa...`, `1131f6ad...`) — *exclude `$`!* | **B:** Mandatory `DC01` Tier-0 check |
| **`5136` / `5137`** | Security (DC) | GPO / AD object modification (ransomware GPO push) | **B:** Mandatory `DC01` check |
| **`4720 / 4728 / 4732`** | Security (DC) | Rogue accounts or Domain Admin additions | **B:** Mandatory `DC01` check |
| **`4769` (`0x17`)** | Security (DC) | RC4 Kerberos TGS burst (Kerberoasting) | Checked in both |
| **`1102` / `104`** | Security / System | Audit / System log cleared (anti-forensics) | **B: HIT (`wevtutil cl Security`)** |

### B. Key Sysmon Event IDs

| Sysmon ID | Event Name | Why You Check It | Status (A vs. B) |
| :--- | :--- | :--- | :--- |
| **`1`** | Process Creation | Decimal PID, `ProcessGuid`, hashes, **`OriginalFileName`** | **B:** Catches renamed `rclone.exe` (`svchost_upd.exe`)! |
| **`3` / `22`** | Network / DNS | Ties exact process to IP:port & domain | **A:** `198.51.100[.]74` · **B:** `198.51.100[.]210` (`18 GB`!) |
| **`7`** | **Image / DLL Load** | **Key DLL side-loading signal** (unsigned DLL in `E:\`/`%TEMP%`) | **A: HIT (`TaxPDF.exe` → unsigned `E:\version.dll`)** |
| **`10`** | Process Access | Credential dumping targeting **`lsass.exe`** | **A:** Negative · **B: HIT (`rundll32 comsvcs.dll`)** |
| **`11`** | File Create | Dropper, archive, ransom note writes | **A:** `syshelper.exe` · **B:** `temp.7z`, `d.dmp`, `locker.exe` |
| **`13`** | Registry Set Value | `HKCU\...\Run` persistence | **A: HIT (`TaxUpdater`)** |
| **`15`** | FileCreateStreamHash | **Mark-of-the-Web (`Zone.Identifier`)** on `.iso` | **A: HIT (`TaxPDF_Pro.iso` from Chrome)** |
| **`23` / `26`** | File Delete | Anti-forensics deletion of dump/archive/tools | **B: HIT (`d.dmp`, `temp.7z` wiped)** |

### C. Compact Queries to Recall Cold

| # | Tool | Compact Query | Purpose |
| :--- | :--- | :--- | :--- |
| **1** | **Falcon CQL** | `#event_simpleName=ImageLoad FileName=/version\.dll/i \| ImageFileName=/TaxPDF\.exe/i` | Spot DLL side-loading on `FIN-LAP-0388` |
| **2** | **Splunk SPL** | `index=windows EventCode IN (5145,4663) Computer="*FILE-SRV*" IpAddress="10.20.14.88"` | Check mapped Finance share encryption |
| **3** | **Splunk (M365)** | `index=m365 sourcetype="CloudAppEvents" AccountUpn="a.sharma@*" ObjectName="*.locked"` | Scope OneDrive auto-synced `.locked` files |
| **4** | **Splunk (Sysmon)** | `index=sysmon (OriginalFileName="rclone.exe" OR CommandLine="*comsvcs*MiniDump*" OR CommandLine="*vssadmin*" OR CommandLine="*bcdedit*")` | Catch renamed `rclone`, LSASS dump, & recovery wipe |
| **5** | **Splunk (`DC01`)** | `index=windows Computer="DC01*" EventCode=4662 (Properties="*1131f6aa*" OR Properties="*1131f6ad*") NOT match(SubjectUserName,"\$$")` | DCSync check (no false positives from `$` accounts!) |
| **6** | **Splunk (FW)** | `index=firewall src_ip IN ("10.20.40.4","10.20.50.1") action="allow" \| stats sum(bytes_sent) as out by src_ip dest_ip \| where out>500000000` | 30-day double-extortion egress spike hunt |
| **7** | **Falcon CQL** | `#event_simpleName=/(ProcessRollup2\|ServiceStarted)/ \| (CommandLine=/(comsvcs\|vssadmin\|wbadmin\|bcdedit\|wevtutil\s+cl)/i OR ServiceName=/PSEXESVC/i)` | Enterprise-wide ransomware precursor & push sweep |

---

## 4. Top 12 Tough Ransomware Interview Q&As

1. **"If `vssadmin.exe` failed with Access Denied on `FIN-LAP-0388`, why did you still treat it as P1?"**  
   Standard users don't need local admin to encrypt their own profile, mapped SMB shares, or OneDrive-synced files. The failure proved she wasn't elevated (good scope intel!) while `.locked` renames still demanded immediate isolation.
2. **"How do you detect DLL Side-Loading when the parent binary (`TaxPDF.exe`) is validly signed?"**  
   Hunt **path + signature relationships**, not parent filenames: **Sysmon `7` / Falcon `ImageLoad`** for an **unsigned DLL loaded from virtual/removable/user-writable paths (`E:\`, `%TEMP%`, `%LOCALAPPDATA%`)** by a signed binary, paired with `VHDMP 1` ISO-mount logs.
3. **"The attacker renamed `rclone.exe` to `svchost_upd.exe`—how do you catch it?"**  
   Never rely on filename alone. Hunt PE **`OriginalFileName`** (`rclone.exe`), command-line flags (`copy`, `sync`, remote syntax), hashes, and **outbound byte spikes (`>500 MB`)** from server VLANs that shouldn't hit external cloud storage on `TCP/443`.
4. **"Why look back 14–30 days instead of just detonation day (Day 4)?"**  
   Detonation is the **end** of the intrusion. Initial access (`VPN-GW-01`), credential theft (`comsvcs.dll`), and exfiltration (`rclone`) happen **days earlier**. Checking only Day 4 misses double extortion—and risks restoring a backup taken *after* dwell time began!
5. **"Should we pay the ransom to restore payments faster?"**  
   Never an IR engineer's unilateral call—it's a joint **Executive, Legal, Cyber Insurance & Law Enforcement** decision (including sanctions/OFAC checks). IR supplies clean facts: backup recoverability, verified exfil scope, and realistic restore ETA.
6. **"Why didn't you pull the power plug on `DB-SETTLE-001`?"**  
   Unplugging destroys volatile RAM (possible decryption keys/loaders), risks DB corruption, and breaks remote DFIR collection. **Falcon isolation + emergency NGFW blocks** stop spread/C2 immediately while keeping evidence intact—power-off is last resort only.
7. **"How do you prove backups aren't poisoned or encrypted too?"**  
   Verify **immutability/air-gap** + audit backup-server access logs → restore into an **isolated clean room** → pick restore points **before Day 1 dwell time** → scan with updated EDR/YARA + run DB integrity checks before prod cutover.
8. **"When do you execute a double `KRBTGT` reset?"**  
   Only when **Tier-0 / DC compromise** is confirmed or cannot be ruled out (non-`$` DCSync `4662`, `NTDS.dit` theft, rogue DA on `DC01`). Reset twice with full AD replication and **≥10-hr TGT lifetime** between resets to evict forged Golden Tickets. If AD is proven clean, document why you skipped it.
9. **"What is your FIRST action on a critical server ransomware P1 before even running queries?"**  
   **Protect backups** (sever network/credential paths to backup repos) + **isolate infected hosts** + **block east-west `445/3389/5985`** while standing up one clear P1 War Room (including Legal early for privilege).
10. **"Why does `4662` DCSync require excluding accounts ending in `$`?"**  
    Domain Controllers legitimately replicate AD with each other using **machine accounts (`DC02$`)**. Filtering out `\$$` eliminates noisy legit replication—while checking unusual non-DC machine accounts separately if DC spoofing is suspected!
11. **"Why did Scenario B trigger the CERT-In 6-hour clock immediately?"**  
    It involved both a **disruptive ransomware incident on critical production systems** AND **confirmed `18 GB` unauthorized data exfiltration**—clearly meeting mandatory reportable incident thresholds under CERT-In directions.
12. **"What single control breaks each attack chain earliest?"**  
    - **Scenario A:** Block `.iso`/`.img` auto-mounting via GPO + AppLocker/WDAC blocking unsigned execution from `%LOCALAPPDATA%`/`E:\`.
    - **Scenario B:** Emergency edge-VPN CVE patching + MFA/cert auth + **Falcon Prevent mode enforced on all servers** + east-west micro-segmentation + immutable 3-2-1-1-0 backups.

---

## 5. Red-Flag Interview Traps to Avoid
- Don't say *"I rebooted/reimaged immediately"* — **always isolate without rebooting and preserve RAM/evidence first** (especially on servers!).
- Don't say *"I checked Day 4 logs so there was no exfiltration"* — **always look back 14–30 days for dwell time and `rclone`/byte spikes**.
- Don't say *"I opened the `.onion` ransom link to check what group it was"* — **never touch `.onion` sites from corporate devices**; use Threat Intel feeds/Legal/specialist partners.
- Don't say *"It's the user's fault for clicking an ad"* — **fix the systemic controls** (GPO ISO mount block, proxy/TI, WDAC, Prevent mode) + non-punitive coaching.
- Don't forget **power-user negative controls** — explicitly state you checked `4104` / PS v2 downgrade as a negative control even when PowerShell wasn't part of the chain!
