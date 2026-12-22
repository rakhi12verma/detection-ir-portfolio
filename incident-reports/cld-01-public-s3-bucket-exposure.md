# Cloud Incident Report & End-to-End IR Walkthrough: Publicly Exposed S3 Bucket (`CLD-01`)

- **Incident ID:** `CLD-2026-0101` (`CLD-01`)
- **Severity:** `Medium → Escalation Triggered to High (Pending Sensitive-Data Download Scope)`
- **Category:** Cloud Misconfiguration / Data Exposure (AWS S3 Public Read & List Access)
- **Primary Stack:** AWS Config · Security Hub · Amazon Macie · AWS CloudTrail · S3 Server Access Logs · S3 Data Events · Amazon Athena · Splunk ES · `jq` · AWS CLI
- **Cross-Cloud Notes Included:** Microsoft Azure Blob Storage & Google Cloud Storage (GCS)
- **Framework Alignment:** NIST SP 800-61r2 (PICERL) & MITRE ATT&CK (Cloud Matrix)
- **Status:** Contained, Scoped, Hardened & Detection-Engineered

> [!IMPORTANT]
> **Disclosure & Integrity Note:** This is a **synthetic, technically realistic Cloud IR reconstruction** built for portfolio demonstration and Senior/Lead IR interview preparation. All AWS account IDs (`123456789012`), bucket names (`corp-fin-reports-prod-example`), usernames (`dev.rahul`), IPs (`198.51.100.0/24` / `203.0.113.0/24` per RFC 5737), and log snippets are illustrative and **do not** represent real employer or client telemetry. Every external indicator is defanged (`[.]`).

---

## 1. Executive Summary (60-Second Brief)

At **10:12:04 UTC**, **AWS Config (`s3-bucket-public-read-prohibited`)** rolled into **Security Hub** alongside an **Amazon Macie** sensitive-data finding alerting that production bucket **`corp-fin-reports-prod-example`** had a bucket policy granting **`Principal: "*"`** permission for `s3:GetObject` and `s3:ListBucket`.

Before simply toggling the bucket private and closing the ticket, I triaged sensitivity first (confirming finance export CSVs, *not* public web assets), queried **CloudTrail management events** to identify the actor (**`dev.rahul`** via a deployment script), and audited `dev.rahul`'s preceding 48-hour activity to rule out credential compromise (confirming a misconfigured deploy/IaC push). Next, because CloudTrail management events **do not log `s3:GetObject`**, I queried **S3 Server Access Logs** (and checked Data Events availability) in **Amazon Athena** to separate noisy internet scanners (`ListBucket` only) from actual external downloads (`HTTP 200` + `bytessent > 0`). Two external IPs (`198.51.100[.]52` and `203.0.113[.]19`) retrieved **3 non-PII summary reports (~4.2 MB)** before containment; **no credentials/keys** were exposed, and **no attacker persistence** was found. I enabled **S3 Block Public Access**, reverted the policy to the last known-good Terraform state, archived all forensic logs, briefed Legal/Privacy with verified download facts (plus exact log-coverage timestamps), hunted all accounts/buckets org-wide, and shipped an **account-level BPA SCP**, **Terraform CI checks**, and a **Sigma detection rule**.

---

## 2. Incident Metadata & Scope

| Attribute | Investigation Details |
| :--- | :--- |
| **AWS Account / Region** | `123456789012` · `us-east-1` (checked ALL regions during scoping) |
| **Exposed Resource** | `s3://corp-fin-reports-prod-example` (finance monthly exports) |
| **Exposure Policy** | `Principal: "*"` → `s3:GetObject`, `s3:ListBucket` (via `PutBucketPolicy`) |
| **Actor / Change Source** | `arn:aws:iam::123456789012:user/dev.rahul` (corporate egress IP, deploy script UA) |
| **Root Cause** | Misconfigured deploy script pushed permissive bucket policy + removed BPA |
| **Exposure Window** | `09:58:12 UTC` → `10:21:40 UTC` (**23 minutes, 28 seconds**) |
| **Primary Alerts** | AWS Config `s3-bucket-public-read-prohibited` + Security Hub + Macie Finding |
| **External Activity** | Scanner `ListBucket` probes + 2 IPs downloaded 3 CSV exports (`~4.2 MB`, `HTTP 200`) |
| **Escalation Outcome** | Upgraded `Medium → High` for verified data-download review with Legal/Privacy |

---

## 3. End-to-End Cloud Exposure & Investigation Flow

```mermaid
flowchart LR
    A["09:58:12 UTC<br/>dev.rahul script<br/>DeleteBPA +<br/>PutBucketPolicy (*)"] --> B["10:12:04 UTC<br/>AWS Config +<br/>Security Hub +<br/>Macie Alert"]
    B --> C["10:14:00 UTC<br/>Triage Sensitivity<br/>Finance CSV Exports<br/>(Not Static Assets!)"]
    C --> D["10:16:30 UTC<br/>CloudTrail Check<br/>Confirm Actor &<br/>Rule Out Hijack"]
    D --> E["10:19:00 UTC<br/>S3 Access Logs<br/>Athena SQL:<br/>List vs. GET 200"]
    E --> F["10:21:40 UTC<br/>Contain<br/>Enable BPA + Revert<br/>Policy (403 Test)"]
    F --> G["10:30:00 UTC<br/>Org-Wide Hunt<br/>Access Analyzer +<br/>All Accounts/Buckets"]
    G --> H["10:45:00+ UTC<br/>Legal Brief + Fix<br/>Account BPA SCP +<br/>Terraform CI Gate"]
```

---

## 4. Reconstructed Timeline (UTC)

| UTC Time | Source / Tool | Event / Action | Finding / Decision |
| :--- | :--- | :--- | :--- |
| `09:58:12` | CloudTrail (Mgmt) | `DeleteBucketPublicAccessBlock` | `dev.rahul` deploy script removed bucket-level Block Public Access |
| `09:58:15` | CloudTrail (Mgmt) | `PutBucketPolicy` | Applied policy allowing `Principal: "*"` → `s3:GetObject`, `s3:ListBucket` |
| `10:03:41` | S3 Access Logs | `REST.GET.BUCKET` (`200`) | External scanner IP probed bucket root (`ListBucket` — metadata only) |
| `10:07:22` | S3 Access Logs | `REST.GET.OBJECT` (`200`) | External IPs `198.51.100[.]52` & `203.0.113[.]19` downloaded 3 CSV exports (`~4.2 MB`) |
| `10:12:04` | Config / SecHub / Macie | Alert Triggered | `s3-bucket-public-read-prohibited` + Macie sensitive-data finding (`Medium → review`) |
| `10:14:00` | SOC / IR Triage | Sensitivity Verified | Confirmed production finance reports (not test/public website assets) |
| `10:16:30` | CloudTrail + Git/Jira | Attribution Check | `dev.rahul` baseline clean (corp IP, no `AccessDenied` bursts); no approved CRQ |
| `10:21:40` | AWS CLI / Terraform | **Containment** | Re-enabled S3 Block Public Access + reverted policy (`curl` verified `403 Forbidden`) |
| `10:30:00` | Org Config / Access Analyzer | Blast-Radius Sweep | Verified no other buckets exposed across member accounts |
| `10:45:00+` | Legal / Platform / PIR | Escalate & Harden | Sent exact download report to Legal/Privacy; deployed account BPA SCP + CI checks |

---

## 5. Alert Trigger (What Appeared on My Screen at `10:12:04 UTC`)

```text
Primary Alert:   AWS Security Hub / AWS Config Rule: s3-bucket-public-read-prohibited (NON_COMPLIANT)
Secondary Alert: Amazon Macie Finding: Policy:IAMUser/S3BucketPublic + SensitiveData:S3Object/Financial
Resource:        arn:aws:s3:::corp-fin-reports-prod-example (Account: 123456789012 · Region: us-east-1)
Policy Diff:     Principal: "*" | Effect: Allow | Action: ["s3:GetObject", "s3:ListBucket"]
Initial Triage:  Medium misconfiguration — immediately treated as High-risk until data sensitivity & download scope proven
```

---

## 6. Multi-Tool Investigation & Exact Queries

### 6.1 CloudTrail Management Events — Who Exposed the Bucket & How?

#### A. Quick CLI Scoping with `jq`
```bash
jq -r 'select(.eventName | test("PutBucketPolicy|PutBucketAcl|PutBucketPublicAccessBlock|DeleteBucketPublicAccessBlock"))
  | select(.requestParameters.bucketName? == "corp-fin-reports-prod-example")
  | [.eventTime, .userIdentity.arn, .sourceIPAddress, .userAgent, .eventName, (.errorCode // "OK")] | @tsv' cloudtrail.jsonl
```

#### B. Splunk SPL — Attribution & Rule Out Account Compromise on `dev.rahul`
```spl
// 1. Exact exposure events on target bucket
index=aws_cloudtrail requestParameters.bucketName="corp-fin-reports-prod-example"
  eventName IN ("PutBucketPolicy","PutBucketAcl","PutBucketPublicAccessBlock","DeleteBucketPublicAccessBlock","PutBucketVersioning","DeleteBucketLogging")
| table _time awsRegion userIdentity.arn sourceIPAddress userAgent eventName requestParameters.bucketPolicy errorCode
| sort 0 _time

// 2. Verify actor baseline (48h lookback) — human mistake vs. hijacked credential?
index=aws_cloudtrail userIdentity.arn="*dev.rahul*" earliest=-48h
| stats count dc(sourceIPAddress) as unique_ips values(sourceIPAddress) as src_ips
        values(awsRegion) as regions values(errorCode) as errors values(eventName) as apis by userAgent
```
**Finding:** `dev.rahul` authenticated solely from the corporate egress IP using an internal deploy script `userAgent` (`Boto3` / internal release tool), with **zero `AccessDenied` bursts**, **zero unfamiliar ASNs**, and **zero IAM persistence calls** (`CreateAccessKey`, `AttachRolePolicy`). Confirmed **misconfiguration**, not credential theft — *while still verifying via Slack/ticket with `dev.rahul` directly!*

---

### 6.2 S3 Server Access Logs & Data Events — Exposure vs. Actual Exfiltration (THE Critical Step!)

> [!WARNING]
> **#1 Cloud Interview Blind Spot — CloudTrail Management Events Do NOT Log `s3:GetObject`!**
> Never close a public S3 bucket ticket by saying *"I checked CloudTrail and saw no exfiltration."* By default, CloudTrail logs **management-plane** events only (`PutBucketPolicy`, `CreateBucket`). To prove whether anyone actually **listed or downloaded** files, you **must** check **S3 Server Access Logs** and/or **S3 Data Events** (if pre-enabled). If neither existed prior to the incident, state that blind spot **explicitly** to Legal/Privacy!

#### A. Amazon Athena SQL — S3 Server Access Logs (Separate `ListBucket` Scanners vs. `GetObject` Downloads)
```sql
-- 1. All successful external reads & listings during exposure window
SELECT requestdatetime, remoteip, operation, key, httpstatus, bytessent, objectsize, useragent, errorcode
FROM s3_access_logs
WHERE bucket = 'corp-fin-reports-prod-example'
  AND parse_datetime(requestdatetime, 'dd/MMM/yyyy:HH:mm:ss Z')
      BETWEEN timestamp '2026-12-22 09:50:00' AND timestamp '2026-12-22 10:30:00'
  AND httpstatus = 200
  AND operation IN ('REST.GET.OBJECT', 'REST.GET.BUCKET', 'REST.HEAD.OBJECT')
  AND remoteip NOT LIKE '10.%'
ORDER BY bytessent DESC
LIMIT 200;

-- 2. Summarize by external IP: distinguish scanners (LIST only) vs. downloaders (GET + bytes)
SELECT remoteip,
       count_if(operation = 'REST.GET.BUCKET') AS list_calls,
       count_if(operation = 'REST.GET.OBJECT') AS get_calls,
       sum(bytessent) AS total_bytes_sent,
       array_agg(DISTINCT key) AS keys_accessed
FROM s3_access_logs
WHERE bucket = 'corp-fin-reports-prod-example'
  AND httpstatus = 200
  AND remoteip NOT LIKE '10.%'
GROUP BY remoteip
ORDER BY total_bytes_sent DESC;
```

#### B. Splunk SPL — If S3 Data Events Are Enabled in CloudTrail
```spl
index=aws_cloudtrail eventSource="s3.amazonaws.com"
  requestParameters.bucketName="corp-fin-reports-prod-example"
  eventName IN ("GetObject","ListObjects","ListObjectsV2","CopyObject","DeleteObject")
  userIdentity.type="AWSAccount" OR isnull(userIdentity.arn)
| stats count values(requestParameters.key) as keys sum(additionalEventData.bytesTransferredOut) as bytes_out
  by sourceIPAddress userAgent eventName errorCode
| sort - bytes_out
```

#### Illustrative S3 Access Log Result
| External IP | `ListBucket` Calls | `GetObject` (`HTTP 200`) | Bytes Sent | Assessment |
| :--- | :---: | :---: | :---: | :--- |
| `198.51.100[.]12` | `1` | `0` | `1,840 B` | Opportunistic scanner (metadata listing only) |
| `198.51.100[.]52` | `1` | `2` | `2.6 MB` | **Downloaded 2 summary CSV exports** |
| `203.0.113[.]19` | `0` | `1` | `1.6 MB` | **Downloaded 1 summary CSV export** |

---

### 6.3 Bucket Classification, Encryption & Object Inspection (AWS CLI / Macie)

```bash
# 1. Inspect current Block Public Access, Policy, ACL, Encryption, Versioning & Logging status
aws s3api get-public-access-block --bucket corp-fin-reports-prod-example
aws s3api get-bucket-policy --bucket corp-fin-reports-prod-example
aws s3api get-bucket-acl --bucket corp-fin-reports-prod-example
aws s3api get-bucket-encryption --bucket corp-fin-reports-prod-example
aws s3api get-bucket-versioning --bucket corp-fin-reports-prod-example
aws s3api get-bucket-logging --bucket corp-fin-reports-prod-example

# 2. List ONLY the specific 3 downloaded keys to inspect content classification (no bulk download needed)
aws s3api head-object --bucket corp-fin-reports-prod-example --key "2026-11/regional-summary.csv"
```
*(Also checked **Amazon Macie** findings for PII, bank account/PAN/card data, or embedded credentials/API keys inside the 3 downloaded objects — confirmed **financial summary totals only, zero raw PII/PCI, zero embedded secrets**.)*

---

### 6.4 Enterprise-Wide Cloud Exposure Hunt (Don't Stop at One Bucket!)

If `dev.rahul`'s deploy script made *one* bucket public, it may have touched *other* buckets or accounts:
```bash
# 1. Check IAM Access Analyzer (Org-level) for ANY other externally accessible S3 buckets
aws accessanalyzer list-findings --analyzer-arn <ORG_ANALYZER_ARN> \
  --filter '{"status":{"eq":["ACTIVE"]},"resourceType":{"eq":["AWS::S3::Bucket"]}}'

# 2. Check Account-level S3 Block Public Access across account 123456789012
aws s3control get-public-access-block --account-id 123456789012
```
```spl
// Splunk: sweep ALL buckets & accounts for BPA removal or public policy grants (30-day lookback)
index=aws_cloudtrail eventName IN ("DeleteBucketPublicAccessBlock","PutBucketPublicAccessBlock","PutBucketPolicy","PutBucketAcl")
  (requestParameters.bucketPolicy="*\"Principal\":\"*\"*" OR eventName="DeleteBucketPublicAccessBlock")
| stats count values(requestParameters.bucketName) as buckets values(eventName) as actions by recipientAccountId userIdentity.arn sourceIPAddress
```

---

### 6.5 Multi-Cloud Equivalents (Azure Blob & GCP Cloud Storage)

| Investigation Step | AWS S3 | Microsoft Azure Blob | Google Cloud Storage (GCS) |
| :--- | :--- | :--- | :--- |
| **Alert / Misconfig** | Config `s3-bucket-public-read-prohibited` + Macie | Defender for Storage / Policy (`allowBlobPublicAccess`) | Security Command Center (`PUBLIC_BUCKET_ACL`) |
| **Control-Plane Audit** | CloudTrail (`PutBucketPolicy` / `DeleteBPA`) | Azure Activity Log (`write` on storageAccount) | Cloud Audit — **Admin Activity** (`setIamPolicy`) |
| **Data-Plane Reads** | S3 Server Access Logs / S3 Data Events | `StorageBlobLogs` (Diagnostic Settings) | Cloud Audit — **Data Access** (`storage.objects.get`) |
| **Account Guardrail** | Account-level BPA + Org **SCP** | Azure Policy (`Deny` public blob access) | Org Policy (`constraints/storage.publicAccessPrevention`) |

---

## 7. Control Gaps — Why This Was Possible in the First Place

| Control Layer | What Happened | Root Cause (Engineering View) | Permanent Fix |
| :--- | :--- | :--- | :--- |
| **Account Guardrails** | Single script removed bucket-level BPA | **Account-level S3 Block Public Access** was not locked on | Enable Account-level BPA + **Org SCP** denying `DeleteBucketPublicAccessBlock` |
| **CI/CD / IaC Pipeline** | Bad policy reached production | No static IaC security gate on Terraform/deploy scripts | Enforce **Checkov / tfsec / OPA** checks + PR review on S3 policies |
| **Logging Defaults** | Verify data-plane coverage | S3 Data Events / Access Logs not mandated across all prod buckets | Mandate Server Access Logging (+ Data Events on crown-jewel buckets!) via Terraform module |
| **IAM Least Privilege** | Developer user could alter bucket policy | `dev.rahul` had direct prod `s3:PutBucketPolicy` & `DeleteBPA` | Restrict policy mutations to reviewed CI/CD role (OIDC + no static prod dev perms) |

---

## 8. Incident Response Actions Taken (NIST SP 800-61r2 / PICERL)

| Phase / Time | Owner | Exact Action Taken | Verification |
| :--- | :--- | :--- | :--- |
| **1. Triage** (`10:12–10:16`) | IR Lead | Verified sensitivity (Macie + prefixes), pulled CloudTrail actor & ruled out hijacked credentials on `dev.rahul`. | Confirmed misconfig; upgraded for download scope |
| **2. Preserve** (`10:16–10:21`) | IR Lead | Archived CloudTrail JSON, offending policy JSON, Macie findings, and S3 Server Access Logs (SHA256 hashed). | Audit trail preserved *before* remediation |
| **3. Contain** (`10:21`) | IR + Cloud Sec | Re-enabled **S3 Block Public Access** (`put-public-access-block`) and reverted policy to last known-good Terraform state. | External unauthenticated `curl` returned `HTTP 403` |
| **4. Scope** (`10:25–10:35`) | IR + Cloud Sec | Quantified 3 downloaded CSVs (`~4.2 MB`, 2 external IPs), swept Org Access Analyzer & 30d CloudTrail across all buckets. | Confirmed 0 other buckets exposed; 0 secrets in files |
| **5. Escalate** (`10:40`) | IR + Legal/Priv | Delivered concise factual brief (exact files, timestamps, IPs, bytes, log-coverage window) for **GDPR / CERT-In 6-hr** evaluation. | Written privacy risk sign-off (no raw PII/PCI) |
| **6. Prevent** (`Day 1–3`) | Platform / IAM | Enabled **account-level BPA**, deployed **Org SCP**, added **Checkov/tfsec CI gates**, trimmed `dev.rahul` perms, shipped **Sigma rule**. | Policy-as-code blocks recurrence automatically |

**Command Used to Remediate Immediately:**
```bash
aws s3api put-public-access-block \
  --bucket corp-fin-reports-prod-example \
  --public-access-block-configuration \
  "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
```

---

## 9. Detection Engineering & Hardening

### Validated Sigma Rule Added
- [`detections/sigma/aws_s3_public_exposure_or_bpa_disabled.yml`](../detections/sigma/aws_s3_public_exposure_or_bpa_disabled.yml) — Detects disabling S3 Block Public Access or applying public-read/write bucket policies (`T1530`, `T1562.008`).

### Hardening Checklist
- [x] Enable **Account-level S3 Block Public Access** across all AWS member accounts.
- [x] Deploy **Org SCP** denying `s3:DeleteBucketPublicAccessBlock` and `s3:PutAccountPublicAccessBlock` (except break-glass security role).
- [x] Enable **S3 Server Access Logging** by default (+ **S3 Data Events** on PII/PCI/Finance buckets).
- [x] Add **Checkov / tfsec** CI gates to reject `Principal: "*"` or missing BPA in Terraform PRs.
- [x] Schedule **Amazon Macie** + **IAM Access Analyzer (External Access)** continuous monitoring.
- [x] Restrict direct human IAM write permissions on prod S3 policies (use reviewed CI/CD pipelines via OIDC).

---

## 10. Defanged Artifacts & MITRE ATT&CK Mapping

| Type | Indicator / Artifact | Context |
| :--- | :--- | :--- |
| **AWS Resource** | `s3://corp-fin-reports-prod-example` | Exposed finance export bucket (`123456789012`, `us-east-1`) |
| **Actor** | `user/dev.rahul` | Misconfigured deploy script (not compromised) |
| **Scanner IP** | `198.51.100[.]12` | `ListBucket` metadata probe only (`0` object downloads) |
| **Download IPs** | `198.51.100[.]52` · `203.0.113[.]19` | `HTTP 200 GET` on 3 CSV exports (`~4.2 MB` total) |

| Tactic | Technique ID | Technique Name | Evidence |
| :--- | :--- | :--- | :--- |
| **Defense Evasion** | `T1562.008` | Impair Defenses: Disable/Modify Cloud Controls | `DeleteBucketPublicAccessBlock` |
| **Collection** | `T1530` | Data from Cloud Storage Object | External `REST.GET.OBJECT` (`HTTP 200`) |
| **Discovery** | `T1619` | Cloud Storage Object Discovery | External `REST.GET.BUCKET` (`ListBucket`) |

---

## 11. Companion Interview Guide
- For **20-sec & 60-sec spoken briefings**, **3-minute STAR walkthrough**, **Event/API & Query revision tables**, **10 tough Cloud IR Q&As**, and **interviewer traps to avoid**, see [`cld-01-interview-prep.md`](cld-01-interview-prep.md).
