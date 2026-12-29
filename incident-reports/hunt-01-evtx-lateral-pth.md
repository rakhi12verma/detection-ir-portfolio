# Threat Hunt Report `HUNT-01`: Lateral Movement via Pass-the-Hash & Impacket `wmiexec.py` (Real EVTX Samples)

- **Hunt ID:** `HUNT-01`
- **Date:** `2026-12-29`
- **Dataset:** Real public captures from `EVTX-ATTACK-SAMPLES` (`Lateral Movement/`):
  1. `LM_4624_mimikatz_sekurlsa_pth_source_machine.evtx` (`PC01.example.corp`, `6` records)
  2. `LM_wmiexec_impacket_sysmon_whoami.evtx` (`IEWIN7`, `7` records)
- **Tool Used:** **Hayabusa v4.5.2** (`dfir-timeline -p standard` & `eid-metrics`)
- **MITRE ATT&CK:** `T1550.002` (Pass-the-Hash) · `T1550.003` (Overpass-the-Hash) · `T1047` (WMI) · `T1021.002` (SMB/Admin Shares) · `T1070.001` (Clear Windows Event Logs) · `T1033` (System Owner/User Discovery)

---

## 1. Formal Hypothesis

> *"Adversaries performing post-exploitation lateral movement will leave distinct authentication and execution anomalies — including `4624 Type 9` (`seclogo`) credential-injection logons preceded by audit-log tampering (`1102`), or `WmiPrvSE.exe` spawning `cmd.exe` with output redirected to `ADMIN$` right after inbound SMB (`TCP/445`)."*

---

## 2. Capture 1 — `PC01.example.corp` (Mimikatz `sekurlsa::pth` Source Machine)

### Reconstructed Timeline (IST / `+05:30`)

| Timestamp | Event ID | Record ID | Exact Evidence Observed |
| :--- | :--- | :--- | :--- |
| `2019-03-18 16:36:25.485` | **`1102`** | `432901` | **Audit log cleared** by `EXAMPLE\user01` (`SubjectLogonId: 0x18a7875`). |
| `2019-03-18 16:36:29.911` | **`4624`** | `432903` | **Logon Type `9` (`NewCredentials`)** · `LogonProcessName: seclogo` · `ProcessName: svchost.exe` · `AuthPkg: Negotiate` · `SrcIP: ::1` · `LogonGuid: {00000000-...}` · new `TargetLogonId: 0x4530f0f`. |
| `2019-03-18 16:36:29.911` | **`4672`** | `432904` | **Special privileges assigned** to `0x4530f0f` (`SeDebugPrivilege`, `SeImpersonatePrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`, `SeTakeOwnershipPrivilege`). |
| `2019-03-18 16:36:29.911` | **`4688`** | `432905` | `C:\Windows\System32\cmd.exe` (PID `1088`) spawned — **`CommandLine` is BLANK**! |
| `2019-03-18 16:36:29.961` | **`4688`** | `432906` | `C:\Windows\System32\conhost.exe` (PID `880`) spawned. |
| `2019-03-18 16:36:46.305` | **`4688`** | `433078` | `C:\Windows\System32\dllhost.exe` (PID `3948`) spawned. |

### Key Analytical Takeaways
- **False-Positive Check (Rule Titles ≠ Proof):** Hayabusa fired 3 alerts (`Successful Overpass the Hash Attempt`, `Pass the Hash Activity 2`, `Outgoing Logon with New Credentials`) on the **exact same `4624` record (`432903`)**. Because legitimate `runas /netonly` also generates `4624 Type 9` (`seclogo` + `Negotiate` + `::1`), analysts must correlate **distinct supporting events**:
  1. `1102` audit-log clear **4 seconds earlier** by the same `SubjectLogonId` (`0x18a7875`).
  2. Immediate `4672` elevated privileges assigned to the new session (`0x4530f0f`).
  3. Immediate `cmd.exe` execution at the exact same millisecond.
- **Telemetry Blind Spot Caught:** `4688` `CommandLine` was **empty**, showing that Windows GPO *"Include command line in process creation events"* was disabled on `PC01`. **Fix:** enable `4688` command-line auditing and/or deploy Sysmon Event ID `1`.
- **Next Pivot (In Production):** Hunt destination hosts for `4624 Type 3` NTLM/Kerberos logons from `PC01`, check `4648` explicit credentials, and check Sysmon `10` for `lsass.exe` access.

---

## 3. Capture 2 — `IEWIN7` (Impacket `wmiexec.py`)

### Reconstructed Timeline (IST / `+05:30`)

| Timestamp | Sysmon ID | Key Evidence Observed |
| :--- | :--- | :--- |
| `2019-05-01 02:02:50.902` | **`3`** | **Inbound SMB (`TCP/445`):** `10.0.2.19:45616 → 10.0.2.18:445` (`System`, PID `4`). **Attacker = `10.0.2.19`** (ephemeral port); **Target = `10.0.2.18`** (SMB listener). |
| `2019-05-01 02:02:51.168` | **`1`** | `WmiPrvSE.exe` (PID `836`, `-secured -Embedding`) → `cmd.exe /Q /c cd \ 1> \\127.0.0.1\ADMIN$\__1556656369.7 2>&1` |
| `2019-05-01 02:02:51.246` | **`1`** | `WmiPrvSE.exe` → `cmd.exe /Q /c cd 1> \\127.0.0.1\ADMIN$\__1556656369.7 2>&1` |
| `2019-05-01 02:02:51.324` | **`1`** | `WmiPrvSE.exe` → `cmd.exe /Q /c whoami /all 1> \\127.0.0.1\ADMIN$\__1556656369.7 2>&1` |
| `2019-05-01 02:02:51.371` | **`1`** | `cmd.exe` (PID `2828`) → `whoami.exe /all` |
| `2019-05-01 02:02:52.402` | **`3`** | **Loopback SMB:** `127.0.0.1:49162 → 127.0.0.1:445` (`System`, PID `4`). |

### Key Analytical Takeaways (3 High-Signal `wmiexec.py` Signatures)
1. **Parent→Child Lineage:** `WmiPrvSE.exe -secured -Embedding` spawning `cmd.exe /Q /c`.
2. **Output Redirection Artifact:** Redirecting `stdout`/`stderr` to **`\\127.0.0.1\ADMIN$\__<epoch>.<rand>`**.
3. **Why the Loopback SMB (`127.0.0.1:49162 → 127.0.0.1:445`) Exists:** WMI does **not** natively stream `stdout` back to the remote caller, so Impacket `wmiexec.py` writes command output to a temp file on the local `ADMIN$` share—triggering a loopback SMB connection—then reads and deletes the file over SMB.

---

## 4. Reproducible Hayabusa Commands

```bash
~/ir-labs/tools/hayabusa/hayabusa-4.5.2-mac-aarch64 dfir-timeline -f "$HOME/ir-labs/datasets/EVTX-ATTACK-SAMPLES/Lateral Movement/LM_4624_mimikatz_sekurlsa_pth_source_machine.evtx" -p standard -o /tmp/day1_pth.csv --no-wizard --quiet -C

~/ir-labs/tools/hayabusa/hayabusa-4.5.2-mac-aarch64 dfir-timeline -f "$HOME/ir-labs/datasets/EVTX-ATTACK-SAMPLES/Lateral Movement/LM_wmiexec_impacket_sysmon_whoami.evtx" -p standard -o /tmp/day1_wmiexec.csv --no-wizard --quiet -C
```

## 5. Preventive & Detective Hardening
- Enable Windows **Command Line Process Auditing** (`4688`) + deploy **Sysmon** (`1`, `3`, `10`).
- Restrict east-west **SMB (`TCP/445`)** and **WMI/DCOM (`TCP/135` + dynamic RPC)** between workstations and servers.
- Alert on `WmiPrvSE.exe → cmd.exe` with `ADMIN$\__` output redirection, and correlate `1102` audit clears with `4624 Type 9`.
- Forward Security logs off-host in real time so local `1102` clearing cannot erase prior evidence.
