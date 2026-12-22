# Interview Preparation Guide: `CLD-01` (Publicly Exposed S3 Bucket)

Companion speaking & fast-revision guide for [`cld-01-public-s3-bucket-exposure.md`](cld-01-public-s3-bucket-exposure.md). Built for **SOC L3/L4, Cloud IR, Detection Engineer & Senior/Lead IR** interviews.

> [!NOTE]
> **How to Frame This Honestly:** Say: *"Here is a sanitized, representative end-to-end Cloud IR walkthrough showing how I triage, scope, contain, and harden a publicly exposed S3 bucket—distinguishing scanners from actual downloads and calling out data-plane logging blind spots."* Never invent real employer client names or account IDs.

---

## 1. Exact Interview Briefings (Pick Your Length)

### A. 20-Second Opening Hook
> "AWS Config, Security Hub, and Macie flagged a production finance S3 bucket (`corp-fin-reports-prod-example`) opened to `Principal: "*"`. I checked sensitivity first, confirmed via CloudTrail it was a misconfigured deploy script by `dev.rahul` (not a hijacked account), proved via **S3 Server Access Logs** that 2 external IPs downloaded 3 non-PII CSVs (`~4.2 MB`), re-enabled Block Public Access while preserving logs, scoped all accounts with IAM Access Analyzer, briefed Legal, and shipped an account-level BPA SCP plus a Terraform CI gate and Sigma rule."

### B. 60-Second Executive Brief
> "At `10:12 UTC`, AWS Config (`s3-bucket-public-read-prohibited`) and Amazon Macie alerted that production bucket `corp-fin-reports-prod-example` was publicly readable and listable (`Principal: "*"`). Instead of just toggling it private and closing the ticket, I triaged sensitivity first (finance summary exports, not static web assets), queried CloudTrail management events to confirm `dev.rahul`'s deploy script removed Block Public Access and applied the policy, and checked `dev.rahul`'s 48-hour baseline to rule out credential compromise. Because CloudTrail management events **do not log `s3:GetObject`**, I queried S3 Server Access Logs in Athena to separate a scanner running `ListBucket` from 2 external IPs downloading 3 summary CSVs (`~4.2 MB`, `HTTP 200`). I archived all logs, re-enabled Block Public Access (`403` verified), confirmed zero other exposed buckets org-wide via IAM Access Analyzer, verified no PII/PCI or secrets inside the 3 downloaded files, briefed Legal/Privacy with exact facts, and shipped account-level BPA, an Org SCP, Checkov/tfsec CI checks, and a Sigma rule."

### C. One-Line Timeline Anchor (Memorize Cold)
```text
09:58:12 DeleteBPA + PutBucketPolicy(*) → 10:03:41 Scanner ListBucket (200) → 10:07:22 2 IPs GET 3 CSVs (4.2 MB)
→ 10:12:04 Config/SecHub/Macie Alert → 10:14 Sensitivity Check → 10:16 CloudTrail Actor Check
→ 10:21:40 Enable BPA (403!) → 10:30 Org Access Analyzer Sweep → 10:45 Legal Brief + SCP/CI/Sigma
```

---

## 2. 3-Minute STAR Walkthrough

- **Situation:** Medium Config/Security Hub alert + Macie sensitive-data finding on `s3://corp-fin-reports-prod-example` (`Principal: "*"` allowing `GetObject` & `ListBucket`).
- **Task:** Determine sensitivity, verify whether this was human error or account compromise, prove whether external IPs actually downloaded data, contain cleanly, scope other buckets/accounts, and prevent recurrence.
- **Action:**
  1. **Sensitivity First:** Confirmed production finance exports via Macie/prefixes (escalated review priority immediately).
  2. **Attribution (CloudTrail Mgmt):** Identified `dev.rahul`'s deploy script calling `DeleteBucketPublicAccessBlock` + `PutBucketPolicy`; audited 48-hour baseline (corp IP, no `AccessDenied` bursts, no IAM persistence) → **misconfig, not takeover**.
  3. **Exfiltration Proof (S3 Access Logs / Athena):** Separated 1 scanner IP (`ListBucket` only) from 2 download IPs (`HTTP 200 GET`, `~4.2 MB`, 3 CSVs). Checked those 3 files for PII/PCI/secrets (none).
  4. **Containment & Preservation:** Archived CloudTrail, policy JSON, Macie, and S3 Access Logs *first* → enabled **S3 Block Public Access** + reverted policy → verified external `curl` returned `403`.
  5. **Org Scope & Legal:** Swept all buckets via **IAM Access Analyzer** & 30-day CloudTrail (0 other exposures) → sent crisp factual brief to Legal/Privacy.
  6. **Systemic Prevention:** Enabled **account-level BPA**, Org **SCP**, **Checkov/tfsec** CI gates, trimmed `dev.rahul`'s prod S3 perms, and added Sigma rule `aws_s3_public_exposure_or_bpa_disabled.yml`.
- **Result:** Exposed window bounded to **23 min 28 sec**, exact 3-file download scope delivered to Legal, zero secrets/PII leaked, zero other buckets exposed, and automated guardrails now block public-policy drift before merge.

---

## 3. Crisp Revision Sheet — CloudTrail Events, Log Sources & Queries

### A. CloudTrail APIs & S3 Operations Checked

| Event / API | Plane | Why You Check It | `CLD-01` Status |
| :--- | :--- | :--- | :--- |
| **`DeleteBucketPublicAccessBlock`** | Management | Reveals who removed bucket-level Block Public Access | **HIT (`09:58:12`)** — `dev.rahul` script |
| **`PutBucketPolicy` / `PutBucketAcl`** | Management | Reveals who granted `Principal: "*"` public access | **HIT (`09:58:15`)** — `GetObject` + `ListBucket` |
| **`PutBucketVersioning` / `DeleteBucketLogging`** | Management | Checks if attacker tried hiding history or disabling logs | **Negative:** logging intact |
| **`CreateAccessKey` / `AttachRolePolicy`** | Management | Checks if actor account (`dev.rahul`) was compromised | **Negative:** no IAM persistence |
| **`REST.GET.BUCKET` (`ListBucket`)** | Data (Access Logs) | Shows enumeration/scanning of object filenames | **HIT (`10:03:41`)** — scanner `198.51.100[.]12` |
| **`REST.GET.OBJECT` (`GetObject`)** | Data (Access Logs) | **Proves actual file downloads** (`HTTP 200` + `bytessent`) | **HIT (`10:07:22`)** — 2 IPs, 3 CSVs (`4.2 MB`) |
| **`PutBucketPublicAccessBlock`** | Management | Remediation event proving BPA restored | **Remediation (`10:21:40`)** — `403` verified |

### B. All Log Sources & Tools Checked & WHY

| Tool / Log Source | Why I Checked It (1-Line Purpose) |
| :--- | :--- |
| **AWS Config + Security Hub** | Initial misconfiguration detection (`s3-bucket-public-read-prohibited`) & org compliance status |
| **Amazon Macie** | Data classification — confirms whether exposed files hold finance/PII/PCI/secrets |
| **CloudTrail (Management Events)** | Identifies *who* exposed the bucket, *when*, from *what IP/UA*, and checks `dev.rahul` baseline |
| **S3 Server Access Logs / Data Events** | **ONLY** way to prove whether external IPs actually listed or downloaded objects! |
| **Amazon Athena** | Fast SQL querying across large S3 Server Access Logs & Org CloudTrail |
| **AWS CLI (`s3api`, `s3control`)** | Inspect BPA/ACL/encryption/versioning/logging, check downloaded keys (`head-object`) & remediate |
| **IAM Access Analyzer (Org)** | Sweeps **all accounts & buckets** to find any other externally accessible S3 buckets |
| **Jira / Git / Terraform PRs** | Confirms no approved change request existed & finds exact offending deploy script/commit |

### C. Queries I Used & Their Exact Purpose

| # | Tool | Compact Query (Copy / Revise Cold) | Purpose (Why I Ran It) |
| :--- | :--- | :--- | :--- |
| **1** | **`jq`** | `jq -r 'select(.eventName\|test("PutBucketPolicy\|PutBucketAcl\|DeleteBucketPublicAccessBlock")) \| [.eventTime,.userIdentity.arn,.sourceIPAddress,.eventName] \| @tsv' cloudtrail.jsonl` | Instant CLI lookup of who exposed the bucket and how |
| **2** | **Splunk SPL** | `index=aws_cloudtrail requestParameters.bucketName="corp-fin-reports-prod-example" eventName IN ("PutBucketPolicy","DeleteBucketPublicAccessBlock")` | Pull exact timeline, `userAgent`, source IP, & offending policy JSON |
| **3** | **Splunk SPL** | `index=aws_cloudtrail userIdentity.arn="*dev.rahul*" earliest=-48h \| stats count dc(sourceIPAddress) values(errorCode) values(eventName) by userAgent` | Rule out credential compromise (human mistake vs. hijacked IAM user) |
| **4** | **Athena SQL** | `SELECT remoteip, count_if(operation='REST.GET.BUCKET') list_calls, count_if(operation='REST.GET.OBJECT') get_calls, sum(bytessent) FROM s3_access_logs WHERE bucket='corp-fin-reports-prod-example' AND httpstatus=200 AND remoteip NOT LIKE '10.%' GROUP BY remoteip` | **Core proof query:** separate scanners (`ListBucket`) from real downloads (`GET 200` + bytes!) |
| **5** | **Splunk SPL** | `index=aws_cloudtrail eventSource="s3.amazonaws.com" eventName IN ("GetObject","ListObjectsV2") (userIdentity.type="AWSAccount" OR isnull(userIdentity.arn))` | Alternative query when **S3 Data Events** are enabled in CloudTrail |
| **6** | **AWS CLI** | `aws s3api get-public-access-block / get-bucket-policy / get-bucket-logging --bucket corp-fin-reports-prod-example` | Confirm exact exposure & logging state before fixing |
| **7** | **AWS CLI** | `aws accessanalyzer list-findings --analyzer-arn <ARN> --filter '{"status":{"eq":["ACTIVE"]},"resourceType":{"eq":["AWS::S3::Bucket"]}}'` | Org-wide sweep for any other public/external S3 buckets |
| **8** | **Splunk SPL** | `index=aws_cloudtrail eventName IN ("DeleteBucketPublicAccessBlock","PutBucketPolicy") (requestParameters.bucketPolicy="*\"Principal\":\"*\"*" OR eventName="DeleteBucketPublicAccessBlock")` | 30-day multi-account hunt for repeated BPA removals or public policies |
| **9** | **AWS CLI** | `aws s3api put-public-access-block --bucket corp-fin-reports-prod-example --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true` | Immediate containment (then verify external `curl` returns `403`!) |

### D. Multi-Cloud One-Line Translation
- **Azure Blob:** `allowBlobPublicAccess` → Activity Log (control) + `StorageBlobLogs` (data) → Azure Policy (`Deny`).
- **GCP GCS:** `allUsers` IAM binding → Admin Activity (control) + Data Access Audit (data) → Org Policy `publicAccessPrevention`.

---

## 4. Top 10 Tough Cloud IR Interview Q&As

1. **"When does a public S3 bucket stay Medium vs. escalate to Critical?"**  
   Three factors: **data sensitivity** (static logo vs. PII/PCI/secrets), **exposure duration**, and **confirmed external `HTTP 200 GET` downloads**—plus honesty about whether access logs existed.
2. **"I checked CloudTrail and didn't see any `GetObject` calls—so no data was stolen, right?"**  
   **Wrong!** CloudTrail **management events** don't log `s3:GetObject` by default. Only **S3 Server Access Logs** or **S3 Data Events** prove object reads.
3. **"What if neither S3 Server Access Logs nor Data Events were enabled?"**  
   Tell Legal/Privacy honestly: *"We cannot prove zero downloads occurred."* Document the exact exposure window, object classification, and recommend enabling access logging/data events on sensitive buckets immediately.
4. **"Shodan listed the bucket—is that a breach?"**  
   `ListBucket` reveals filenames (metadata risk), not file contents. Only `REST.GET.OBJECT` with `HTTP 200` and `bytessent > 0` on sensitive files proves object exfiltration.
5. **"Why didn't you just click 'Make Private' the second the alert popped?"**  
   I check sensitivity + **preserve the bad policy JSON and log snapshot first** so we have full audit evidence for Legal/PIR while containing fast (here, within 9 minutes of alert!).
6. **"How do you know `dev.rahul` wasn't compromised?"**  
   48-hour CloudTrail baseline: corporate IP only, expected deploy-script `userAgent`, zero `AccessDenied` bursts, zero IAM persistence calls, plus direct confirmation from `dev.rahul` & Git/deploy logs.
7. **"Why isn't bucket-level Block Public Access enough?"**  
   Because anyone with `s3:DeleteBucketPublicAccessBlock` (like `dev.rahul`) can turn it right back off! Pair **account-level BPA** with an **Org SCP** denying removal + **Terraform CI checks (Checkov/tfsec)**.
8. **"Should you enable S3 Data Events on every bucket in the enterprise?"**  
   Not blindly—Data Events on high-volume buckets can be **very expensive**! Use **S3 Server Access Logs** broadly (much cheaper) and enable **Data Events selectively on crown-jewel PII/PCI/finance buckets**.
9. **"How do you verify remediation actually worked?"**  
   Re-check `get-public-access-block`, run an **unauthenticated external `curl`** (confirm `HTTP 403 Forbidden`), and confirm AWS Config rule returns **`COMPLIANT`**.
10. **"What metrics would you report as an IR Lead after `CLD-01`?"**  
    Exposure window (`23m 28s`), MTTD (`14m`), MTTC (`9m`), total external bytes downloaded (`4.2 MB`), `% prod buckets with BPA + access logging enabled`, and `% Terraform PRs blocked by Checkov pre-merge`.

---

## 5. Red-Flag Traps to Avoid
| Trap | Why Interviewers Dock Points | What To Say Instead |
| :--- | :--- | :--- |
| Saying *"CloudTrail showed no `GetObject`"* | Proves you don't know mgmt vs. data plane! | Check **S3 Server Access Logs / Data Events** |
| Fixing only the one bucket | Misses systemic root cause & other buckets | Sweep org via **Access Analyzer** + ship **account BPA SCP** |
| Calling scanners "data breach" | Inflates severity without proof | Separate **`ListBucket`** vs. **`GetObject 200` + bytes** |
| Assuming human error without checking actor | Misses compromised developer keys | Audit actor's 48h CloudTrail baseline + verify with user |

---

## 6. Quick Pre-Interview Checklist
- [ ] Memorize the **1-line timeline anchor** (`09:58` → `10:03` → `10:07` → `10:12` → `10:21` → `10:30` → `10:45`).
- [ ] Remember the **#1 Cloud IR line**: *"CloudTrail management events don't log `s3:GetObject`—always check S3 Server Access Logs or Data Events."*
- [ ] Know **Queries #1, #3, #4, #7, #9** cold (`jq`, actor baseline, Athena `List` vs `GET`, Access Analyzer, `put-public-access-block`).
- [ ] Practice the **20-second hook** aloud once and mention the **cost trade-off** of S3 Data Events vs. Server Access Logs!
