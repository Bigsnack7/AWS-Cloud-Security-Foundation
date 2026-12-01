# Terraform Honeypot Lab

**Deception-based threat detection on AWS: three isolated decoys, centralized telemetry, version-controlled hunting queries, and a keyless CI/CD pipeline. All of it is Terraform.**

![Terraform](https://img.shields.io/badge/Terraform-1.10%2B-7B42BC?logo=terraform&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-EC2%20%7C%20CloudWatch%20%7C%20CloudTrail-FF9900?logo=amazonaws&logoColor=white)
![CI](https://img.shields.io/badge/CI-Checkov%20%7C%20IAM%20Access%20Analyzer-2563eb)
![Auth](https://img.shields.io/badge/CI%20auth-GitHub%20OIDC%20%28no%20static%20keys%29-0ea5e9)
![Status](https://img.shields.io/badge/telemetry-Linux%20%7C%20Web%20%7C%20Windows-2ea44f)

`Cloud Security` · `AWS` · `Terraform` · `Detection Engineering` · `Blue Team` · `IaC` · `DevSecOps`

> **Looking for the 60-second version?** Read [At a glance](#at-a-glance), then jump to [Proof it works](#proof-it-works).

---

## At a glance

| | |
|---|---|
| **What it is** | An opt-in AWS lab that deploys SSH, web, and RDP decoys, collects their telemetry, and gives an analyst the queries to investigate it. |
| **Why it matters** | It covers the full security-engineering loop: *build, expose deliberately, observe, detect, govern, tear down.* |
| **Isolation** | One VPC per decoy. No peering, no NAT, no load balancer. Private subnets have no default route. |
| **Deployment security** | GitHub Actions assumes separate plan, apply, and destroy roles through OIDC. Roles are permission-bounded and gated by protected environments. |
| **Assurance** | 29 offline tests, a plan-time security guard, and a Checkov scan (305 passed, 0 failed, 52 skipped). |
| **Verified end to end** | Controlled attacks reached CloudWatch for Cowrie, the web form, RDP failed logons (Event 4625), and Sysmon. A saved Logs Insights brute-force query returned results on real events. |

> [!WARNING]
> **This lab costs money and intentionally exposes hosts to the internet.** EC2, EBS, public IPv4, log ingestion and storage, S3, alarms, data transfer, and optional security services all bill. The AWS Budget sends alerts; it does **not** cap spending. Review the exact plan, exposure, and cost before you apply anything.

---

## Contents

- [Architecture](#architecture)
- [Proof it works](#proof-it-works)
- [Honeypot components](#honeypot-components)
- [Detection engineering](#detection-engineering)
- [Security design](#security-design)
- [CI/CD](#cicd)
- [Quick start](#quick-start)
- [Cost management](#cost-management)
- [Known limitations](#known-limitations)
- [Validation status](#validation-status)
- [Repository layout](#repository-layout)
- [Skills demonstrated](#skills-demonstrated)

---

## Architecture

Four planes, one flow: **untrusted traffic** hits **isolated decoys**, which emit **telemetry** that feeds **detection**, while a **governance** layer and a **keyless deployment pipeline** keep the whole thing auditable and reproducible.

```mermaid
%%{init: {
  "theme": "base",
  "themeVariables": {
    "fontFamily": "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
    "fontSize": "14px",
    "lineColor": "#64748b",
    "primaryTextColor": "#0f172a"
  },
  "flowchart": { "curve": "basis", "nodeSpacing": 35, "rankSpacing": 70, "htmlLabels": true }
}}%%
flowchart LR
  NET(["🌐 <b>PUBLIC INTERNET</b><br/>scanners · brute-forcers · bots"])

  subgraph DECOY["① DECOY PLANE &nbsp;·&nbsp; 3 isolated VPCs &nbsp;·&nbsp; no peering &nbsp;·&nbsp; no NAT"]
    LNX["🐧 <b>Cowrie SSH</b><br/>TCP 22<br/>shell-session capture"]
    WEB["🕸️ <b>Flask web decoy</b><br/>TCP 80<br/>WordPress · .env · admin lures<br/>honeytokens"]
    WIN["🪟 <b>Windows Server</b><br/>RDP 3389 · SMB 445 (opt-in)<br/>Security · Sysmon · PowerShell"]
  end

  subgraph TELE["② TELEMETRY PLANE"]
    CWL[("☁️ <b>CloudWatch Logs</b><br/>Cowrie JSON · web access JSON<br/>Windows XML · heartbeats")]
  end

  subgraph DETECT["③ DETECTION PLANE"]
    QRY["🔎 <b>9 Logs Insights queries</b><br/>SSH · web · RDP · PowerShell<br/>privilege · log-clearing · admin"]
    ALM["🚨 <b>Alarms</b><br/>EC2 status · heartbeat"]
  end

  subgraph GOV["④ GOVERNANCE PLANE"]
    TRAIL["📜 <b>CloudTrail</b><br/>multi-region · log validation"]
    AUD[("🗄️ <b>S3 audit bucket</b><br/>versioned · encrypted<br/>90-day lifecycle")]
    BUD["💵 <b>AWS Budget</b><br/>spend alerts"]
    OPT["🛡️ <b>Opt-in</b><br/>GuardDuty · Security Hub<br/>Config · VPC Flow Logs"]
  end

  subgraph CTRL["⚙️ CONTROL PLANE &nbsp;·&nbsp; keyless CI/CD"]
    GH["🐙 <b>GitHub Actions</b><br/>plan · apply · destroy<br/>protected environments"]
    OIDC{{"🔑 <b>IAM OIDC</b><br/>short-lived credentials"}}
    ROLES["👤 <b>3 scoped roles</b><br/>plan · apply · destroy<br/>permission-boundary capped"]
    TF["🧱 <b>Terraform</b><br/>reviewed plan only"]
    STATE[("🔒 <b>S3 remote state</b><br/>native lock · prevent_destroy")]
  end

  NET -- "CIDR allow-list<br/>per-decoy security group" --> LNX
  NET -- "CIDR allow-list" --> WEB
  NET -- "CIDR allow-list" --> WIN

  LNX -- "CloudWatch Agent" --> CWL
  WEB -- "CloudWatch Agent" --> CWL
  WIN -- "CloudWatch Agent" --> CWL

  CWL --> QRY
  CWL --> ALM
  TRAIL --> AUD

  GH -- "OIDC token<br/>environment claim" --> OIDC --> ROLES --> TF
  TF <--> STATE
  TF -. "provisions" .-> DECOY
  TF -. "provisions" .-> TELE
  TF -. "provisions" .-> GOV

  classDef ext fill:#0f172a,stroke:#0f172a,color:#f8fafc,stroke-width:2px
  classDef decoy fill:#fff7ed,stroke:#ea580c,color:#431407,stroke-width:2px
  classDef tele fill:#ecfeff,stroke:#0891b2,color:#083344,stroke-width:2px
  classDef detect fill:#fefce8,stroke:#ca8a04,color:#422006,stroke-width:2px
  classDef gov fill:#ecfdf5,stroke:#059669,color:#064e3b,stroke-width:2px
  classDef ctrl fill:#f5f3ff,stroke:#7c3aed,color:#2e1065,stroke-width:2px

  class NET ext
  class LNX,WEB,WIN decoy
  class CWL tele
  class QRY,ALM detect
  class TRAIL,AUD,BUD,OPT gov
  class GH,OIDC,ROLES,TF,STATE ctrl

  style DECOY fill:#fffaf5,stroke:#fdba74,stroke-width:2px,color:#9a3412
  style TELE fill:#f0fdff,stroke:#67e8f9,stroke-width:2px,color:#155e75
  style DETECT fill:#fffef0,stroke:#fde047,stroke-width:2px,color:#854d0e
  style GOV fill:#f0fdf4,stroke:#86efac,stroke-width:2px,color:#166534
  style CTRL fill:#faf5ff,stroke:#c4b5fd,stroke-width:2px,color:#5b21b6
```

### Design decisions

| Decision | Detail | Trade-off |
|---|---|---|
| One VPC per decoy | No peering; separate subnets and security groups | More resources to manage |
| No NAT Gateway or load balancer | Lower cost, fewer moving parts | Instances use public IPv4 addresses |
| Egress limited to TCP 443 | Reaches CloudWatch and Systems Manager | Destinations are **not** restricted to AWS endpoints, so arbitrary HTTPS egress remains a containment risk |
| CIDR-gated listeners | Ingress rules exist only for enabled decoys and listed CIDRs | Broad CIDRs mean internet-wide exposure |
| Systems Manager for admin | `AmazonSSMManagedInstanceCore` attached when enabled | Requires SSM to be enabled |
| OIDC roles per action | Separate plan, apply, and destroy roles with environment claims | Trust conditions and environment protections must be configured outside Terraform |
| Separate OIDC Terraform state | `terraform/github-oidc/` uses its own local state | Local state must be protected separately from CI state |

### Defaults

These are starter values, not a description of the deployed dev environment.

| Component | Purpose | Example default |
|---|---|---|
| Linux EC2 | Cowrie SSH decoy | Disabled |
| Web EC2 | Flask decoy | Disabled |
| Windows EC2 | RDP decoy with Sysmon and PowerShell telemetry | Disabled |
| SMB listener | Optional Windows TCP 445 exposure | Disabled |
| CloudWatch Logs | Application, host, and health logs | 7-day retention |
| CloudTrail + S3 | Multi-region management-event trail with integrity validation | Enabled; 90-day object lifecycle |
| GuardDuty, Security Hub, AWS Config, VPC Flow Logs | Optional findings, configuration recording, flow metadata | Disabled |
| AWS Budget | Monthly spend notifications | Enabled, USD 5 threshold |

---

## Proof it works

The strongest claim a lab can make is "I attacked it and the telemetry showed up." This one has controlled-test evidence for each decoy.

**Validated detection path (Windows RDP):**

```mermaid
%%{init: {"theme":"base","themeVariables":{"fontFamily":"ui-monospace, Menlo, Consolas, monospace","fontSize":"13px"}}}%%
flowchart LR
  A["🖥️ mstsc<br/>failed logon"] --> B["🛡️ TCP 3389<br/>allow-list"]
  B --> C["🪟 Security<br/>Event 4625"]
  C --> D["📡 CloudWatch<br/>Agent"]
  D --> E["☁️ /honeypot/dev/<br/>windows/security"]
  E --> F["🔎 Logs Insights<br/>failures &ge; 5 / 5 min"]
  F --> G["✅ 2 rows<br/>9 and 8 failures"]

  classDef step fill:#f8fafc,stroke:#475569,color:#0f172a,stroke-width:1.5px
  classDef win fill:#ecfdf5,stroke:#059669,color:#064e3b,stroke-width:2px
  class A,B,C,D,E,F step
  class G win
```

| Decoy | What was tested | Observed result |
|---|---|---|
| **Cowrie (Linux)** | One controlled SSH session | Full event chain in `/honeypot/dev/linux/cowrie`, from `session.connect` through `session.closed`, including four `command.input` events |
| **Flask (web)** | One controlled form POST to `/wp-login.php` | Event in `/honeypot/dev/web/access` with `form_fields: ["log","pwd"]`, `credential_submission: true`, and the `wordpress_admin_probe` honeytoken. Values are never logged |
| **Windows heartbeat** | Scheduled health task | Three healthy events in `/honeypot/dev/health/windows`, two from the scheduled task |
| **Windows Security + Sysmon** | Rebuilt, Terraform-created instance | Security events and Sysmon Event IDs 1, 3, 11, and 22 delivered, with no manual patching |
| **Windows RDP failed logons** | Three controlled `mstsc` attempts | Event 4625 delivered for each attempt (logon type 3, NTLM) |
| **`windows-rdp-brute-force` query** | Run against real 4625 events | XML parsing and source grouping worked; the `>= 5` threshold returned exactly two rows (9 and 8 failures) from the test source |

**Scope of the evidence.** These are point-in-time samples that verify the event paths for those specific requests. They do not establish continuous health, complete event coverage, negative testing of other source CIDRs, or alarm behavior. See [Validation status](#validation-status).

<details>
<summary><b>Linux Cowrie runtime evidence</b></summary>

The captured session (2026-11-20 UTC) includes `cowrie.session.connect`, `cowrie.client.version`, `cowrie.client.kex`, `cowrie.login.success`, `cowrie.client.size`, `cowrie.session.params`, four `cowrie.command.input` events, `cowrie.log.closed`, and `cowrie.session.closed`. The terminal shows `whoami`, `uname -a`, `ls`, and `exit`. Identifying fields and submitted credentials are redacted.

![Redacted Cowrie shell session showing the test commands](docs/deployment-evidence/cowrie-session-transcript-redacted.png)

![Redacted CloudWatch event names for connection, client version, and key exchange](docs/deployment-evidence/cowrie-cloudwatch-handshake-redacted.png)

![Redacted CloudWatch event names for login, commands, TTY close, and session close](docs/deployment-evidence/cowrie-cloudwatch-session-events-redacted.png)

</details>

<details>
<summary><b>Web honeypot runtime evidence</b></summary>

A WordPress-style login form and a controlled POST to `/wp-login.php`, observed in `/honeypot/dev/web/access`. The event records `method: POST`, `form_fields: ["log", "pwd"]`, `credential_submission: true`, and the `wordpress_admin_probe` honeytoken. Field names are logged, **not** submitted values. The screenshot is a sanitized composite.

![Sanitized web honeypot form and CloudWatch POST event](docs/deployment-evidence/web-cloudwatch-post-redacted.png)

</details>

<details>
<summary><b>Windows heartbeat evidence</b></summary>

Three `windows-honeypot` events with `status: healthy` in `/honeypot/dev/health/windows` on 2026-11-20 (UTC): one manual trigger at about 12:08 UTC and two scheduled-task runs at about 12:11 and 12:16 UTC. Each arrived roughly five seconds after its payload timestamp.

![Redacted Windows healthy heartbeat events in CloudWatch](docs/deployment-evidence/windows-heartbeat-cloudwatch-redacted.png)

</details>

<details>
<summary><b>Windows Security and Sysmon evidence</b></summary>

The rebuilt Windows instance was created by Terraform without manual patching. CloudWatch received Security and Sysmon telemetry, with observed Sysmon Event IDs 1 (Process Create), 3 (Network Connection), 11 (File Create), and 22 (DNS Query). The Event ID 1 stream included creation of `write-health.ps1` at 13:17:53 UTC, and the screenshot shows an Event ID 3 at 13:18:46 UTC. Instance, host, and network identifiers are omitted.

![Sanitized Windows Sysmon event evidence summary](docs/deployment-evidence/windows-sysmon-events-redacted.png)

</details>

<details>
<summary><b>Windows ingress allow-list validation</b></summary>

The Windows security group shows TCP 3389 and TCP 445 with a single `/32` operator source CIDR. This confirms the allow-list at inspection time and why controlled attempts could reach the host. It does not prove RDP/SMB authentication succeeded or test other source addresses.

![Redacted Windows security-group rules for TCP 3389 and 445](docs/deployment-evidence/windows-ingress-allow-list-redacted.png)

</details>

<details>
<summary><b>Windows failed RDP logon (Event 4625) evidence</b></summary>

Three controlled `mstsc` attempts produced Event ID 4625 in CloudWatch at 07:13:50, 07:14:00, and 07:14:08 UTC. The XML records show the failed account `fakeadmin`, logon type 3 (network), NTLM authentication, and the test source address.

The fixed XML regex was validated in Logs Insights: it parsed `src_ip` from the single-quoted XML and returned one source across three five-minute bins (07:10, 07:20, 07:30 UTC), with status `Showing 3 of 15 matched`. With `filter failures >= 5` enabled, the query scanned 223 Security records and returned exactly two rows: 07:30 UTC with 9 failures and 07:50 UTC with 8 failures.

![Redacted CloudWatch failed-RDP logon XML summary](docs/deployment-evidence/windows-rdp-4625-cloudwatch-redacted.png)

![Redacted 4625 account and network details](docs/deployment-evidence/windows-rdp-4625-details-redacted.png)

![Redacted 4625 event metadata and authentication details](docs/deployment-evidence/windows-rdp-4625-event-redacted.png)

![Redacted CloudWatch Logs Insights showing three bins and 15 matched 4625 events](docs/deployment-evidence/windows-rdp-4625-logs-insights-redacted.png)

![Redacted CloudWatch Logs Insights showing two RDP brute-force rows](docs/deployment-evidence/windows-rdp-brute-force-validated-redacted.png)

</details>

<details>
<summary><b>Windows account lifecycle test (command execution only)</b></summary>

A controlled SSM transcript shows a test account being created, added to Administrators, removed, and deleted (`net user` / `net localgroup`). SSM reported `Success` for all four commands and the temporary parameter file was deleted. The expected Security events are 4720, 4732, 4733, and 4726. This confirms command execution; it does **not** confirm those events reached CloudWatch or that the account-activity query matched them.

![Sanitized PowerShell and SSM account lifecycle evidence](docs/deployment-evidence/windows-account-lifecycle-ssm-redacted.png)

</details>

---

## Honeypot components

| Decoy | Simulates | Telemetry |
|---|---|---|
| **Cowrie** (Linux) | SSH server on TCP 22 | Cowrie JSON events, host logs, heartbeat |
| **Flask app** (Linux) | WordPress, `.env`, and admin paths on TCP 80 | JSON access logs, honeytoken hits |
| **Windows Server** | RDP on TCP 3389 (SMB 445 optional) | Security, System, Sysmon, PowerShell events |

### Cowrie SSH honeypot

Runs Cowrie as a decoy on TCP 22 (not an administration service) and forwards its JSON event log, host logs, and a health heartbeat to CloudWatch Logs.

### Flask web honeypot

Serves HTTP on TCP 80 with routes that mimic common WordPress, `.env`, and admin probes. It logs JSON request events and honeytoken indicators. Form logging records submitted field names and a credential-submission flag, **not** raw passwords.

### Windows RDP honeypot

Exposes an RDP decoy only when enabled and allowed by explicit CIDRs. SMB is a separate opt-in. This is the most expensive component because of compute and licensing costs.

**Telemetry when enabled:**

- Windows Security and System event collection
- Sysmon process, network, file, DNS, and selected registry events
- PowerShell script-block logging
- CloudWatch Agent forwarding for Windows events and health records

**Agent integrity.** The CloudWatch Agent MSI is pinned to version `1.300074.1b2005`. Bootstrap verifies the expected SHA-256 (`3891c26f477cc47cf1b3965b18ffb25532b67e4534b60f692cb6605b6bee1577`) before installing. The package's Authenticode signature was reported valid, signed by Amazon Web Services, Inc.

> [!NOTE]
> Public listener exposure is intentional for every decoy. Avoid broad CIDRs unless internet-wide exposure is deliberate. Exposure can lead to host compromise, outbound abuse, and log-ingestion and data-transfer charges.

---

## Detection engineering

Nine version-controlled CloudWatch Logs Insights queries support manual investigation. Terraform saves the definitions; it does not schedule them or open incidents. Run them in Logs Insights over a time range you choose.

| Query | Source | Focus |
|---|---|---|
| [`cowrie-ssh-brute-force.sql`](detections/cloudwatch-logs-insights/cowrie-ssh-brute-force.sql) | Cowrie JSON | Failed SSH logins grouped by source |
| [`cowrie-command-execution.sql`](detections/cloudwatch-logs-insights/cowrie-command-execution.sql) | Cowrie JSON | Commands entered in shell sessions |
| [`cowrie-post-exploitation.sql`](detections/cloudwatch-logs-insights/cowrie-post-exploitation.sql) | Cowrie JSON | Download/execute, persistence, evasion, credential-file patterns |
| [`web-path-scanning.sql`](detections/cloudwatch-logs-insights/web-path-scanning.sql) | Flask access JSON | Repeated honeytoken and 404 path probes |
| [`windows-rdp-brute-force.sql`](detections/cloudwatch-logs-insights/windows-rdp-brute-force.sql) | Windows Security XML | Failed logons with a parsed source IP |
| [`windows-suspicious-powershell.sql`](detections/cloudwatch-logs-insights/windows-suspicious-powershell.sql) | PowerShell and Sysmon XML | Suspicious PowerShell and evasion strings |
| [`windows-privilege-escalation.sql`](detections/cloudwatch-logs-insights/windows-privilege-escalation.sql) | Windows Security/System XML | Special privileges, service installs, scheduled tasks |
| [`windows-event-log-clearing.sql`](detections/cloudwatch-logs-insights/windows-event-log-clearing.sql) | Windows Security/System XML | Event-log clearing and related commands |
| [`windows-admin-activity.sql`](detections/cloudwatch-logs-insights/windows-admin-activity.sql) | Windows Security XML | Privileged logons, account/group changes, lockouts, audit-policy changes |

**Validation scope.** Of the nine queries, `windows-rdp-brute-force` has been run against real events (see [Proof it works](#proof-it-works)). The other eight are consistent with the configured event sources at the repository level, but their saved-query results and XML parsing across all configured channels still need runtime validation.

See the [query guide](detections/cloudwatch-logs-insights/README.md) for details and limitations. Restrict access to Cowrie logs, since attempted credentials may be recorded, and keep retention short.

---

## Security design

### Governance baseline

- **Region lock.** Deployment is restricted to `us-east-1`. Terraform variable validation, workflow region choices, a state-region preflight, and the reviewed-plan guard reject other regions. The bootstrap-state and OIDC roots enforce the same.
- **Tagging.** Taggable resources inherit `Project`, `Environment`, `ManagedBy`, and `DataClassification` from their provider. The OIDC role module rejects missing or empty governance tags, and the plan guard checks required keys and values.
- **Encryption and access.** S3 state and audit buckets use server-side encryption, public-access blocking, and TLS-only policies. EC2 root volumes are encrypted, and CloudWatch Logs uses its AWS-managed at-rest encryption.
- **Automated checks.** CI runs a pinned Checkov scan, Terraform format and validate across the main, bootstrap, and OIDC roots, the plan security guard, and IAM policy validation. IAM policies are also validated with IAM Access Analyzer in the reviewed-plan workflow.

### Single-account security baseline

This is not an AWS Organizations landing zone. It does not create accounts, OUs, SCPs, delegated administrators, or a log-archive account.

- **VPC Flow Logs** (opt-in): accepted and rejected flow metadata for each decoy VPC, delivered to a dedicated log group. No packet payloads.
- **AWS Config** (opt-in): records supported resources and evaluates managed rules for CloudTrail, log validation, public S3 access, root/IAM-user MFA, and encrypted EBS. Enabling Flow Logs also enables `VPC_FLOW_LOGS_ENABLED`.
- **Security Hub** (opt-in): subscribes to AWS Foundational Security Best Practices v1.0.0, with findings forwarded to the alert topic. Intentional honeypot exposure may generate findings; triage them against the documented exposure design rather than suppressing blindly.
- **GuardDuty**: independently controlled by `enable_guardduty`.

These controls are regional except for account-level checks, and they do not replace Organizations governance, cross-account monitoring, incident response, or a production security review.

### Centralized logging and audit integrity

- CloudTrail records all read and write management events, including global service events, across regions. Log-file validation is on, and delivery targets the `cloudtrail/` S3 prefix.
- The audit bucket uses S3-managed encryption, enforced bucket-owner ownership, all four Block Public Access settings, and a TLS-only policy. CloudTrail permissions are limited to its exact trail ARN and source account; AWS Config receives a separate, source-account-scoped write path when enabled.
- Versioning is on. Current and noncurrent versions expire after `audit_log_retention_days` (90 by default). Lab EC2 instances and GitHub deployment roles have **no read access** to audit objects; analyst access must come from a separately authorized identity.
- Application, host, health, and optional Flow Logs use `STANDARD` log groups with finite retention (7 days by default).
- The plan guard checks these settings as configuration, which is not proof of live delivery. After deployment, verify with `aws cloudtrail get-trail-status` and `aws cloudtrail validate-logs`.

### Network foundation

- Each decoy has its own VPC, internet gateway, public honeypot subnet, isolated private subnet, route tables, and security group. No peering, transit gateway, or inter-decoy connectivity exists.
- The public route table has only an internet-gateway default route. Public IPs are assigned explicitly to enabled decoys; subnet auto-assign is off. The private route table has no routes and is not attached to a workload.
- Listener rules (TCP 22, 80, 3389, optional 445) exist only for enabled decoys and configured CIDRs (empty by default). The only egress rule is TCP 443 to IPv4 destinations; destinations are not restricted to AWS endpoints.
- The VPC CIDR must be a canonical IPv4 /16 through /20. The plan guard checks the expected three-VPC topology, subnet and route separation, explicit ingress, HTTPS-only egress, and absence of peering.
- Each isolated VPC's default security group is managed with no ingress or egress rules.

### Terraform remote state

Created by the separate `terraform/bootstrap-state/` stack with server-side encryption, versioning, public-access blocking, a TLS-only policy, native S3 locking (`use_lockfile`), and `prevent_destroy`, so teardown never removes it.

### IAM

- EC2 instance roles grant CloudWatch log-delivery permissions for the configured log groups. When Systems Manager is enabled, `AmazonSSMManagedInstanceCore` is attached.
- Instance and Flow Logs roles carry customer-managed permissions boundaries. The Config role uses `AWS_ConfigRole` as its boundary. The deployment policy requires these exact boundaries.
- The optional Flow Logs and Config roles are trust-restricted to this account and region.
- The [`terraform/github-oidc/`](terraform/github-oidc/) root provisions the GitHub OIDC provider and three roles through the reusable [`terraform/modules/iam/oidc-role/`](terraform/modules/iam/oidc-role/) module:

| Role | Trusts | Permissions |
|---|---|---|
| `honeypot-soc-dev-github-plan` | `terraform-plan` environment only | Scoped read access, state read, lock-file operations |
| `honeypot-soc-dev-github-apply` | `terraform-apply` environment only | Create/update for lab resources |
| `honeypot-soc-dev-github-destroy` | `terraform-destroy` environment only | Separate destroy permissions |

- Every deployment role has a permissions boundary. Apply and destroy roles explicitly deny changes to all three roles and the OIDC provider.
- To stay within IAM quotas, the apply role splits permissions between an inline policy and a customer-managed policy; the destroy role uses an inline policy. Plan validation checks the 6,144-character managed-policy limit and the 10,240-character aggregate inline limit.
- The apply role can pass only the instance, Config, and Flow Logs roles to their matching services, cannot alter their boundaries, and cannot read audit objects. The destroy role explicitly denies deleting lab bucket objects.
- IAM Access Analyzer validates rendered trust and identity policies, and a local guard rejects broad wildcard write actions.
- No long-lived AWS access keys are used. Set the repository variables `AWS_PLAN_ROLE_ARN`, `AWS_APPLY_ROLE_ARN`, and `AWS_DESTROY_ROLE_ARN` from the OIDC Terraform outputs. Required reviewers and branch restrictions must be configured on each GitHub environment. Human admin and auditor roles are intentionally deferred.

For module responsibilities, contracts, and state boundaries, see the [Terraform module guide](terraform/modules/README.md).

---

## CI/CD

Workflows authenticate to AWS with GitHub Actions OIDC: short-lived credentials, no stored access keys.

| Workflow | Purpose |
|---|---|
| [`terraform-ci.yml`](.github/workflows/terraform-ci.yml) | Checkov scan, formatting, backend-free init, validation, plan/IAM guards, telemetry-contract tests |
| [`terraform-plan-apply.yml`](.github/workflows/terraform-plan-apply.yml) | Validates rendered IAM policies with Access Analyzer, then produces a plan artifact for review (never applies) |
| [`terraform-apply.yml`](.github/workflows/terraform-apply.yml) | Applies the exact saved plan after confirmation and provenance checks |
| [`terraform-destroy.yml`](.github/workflows/terraform-destroy.yml) | Creates a separate destroy plan for review |
| [`terraform-destroy-apply.yml`](.github/workflows/terraform-destroy-apply.yml) | Applies the reviewed destroy plan after confirmation and provenance checks |

**Provenance.** Apply and destroy-apply verify the source workflow run, commit, run attempt, region, state backend, and SHA-256 digest of the downloaded plan *before* assuming their OIDC roles.

**Plan guard.** Normal apply plans are checked from Terraform's rendered JSON. The guard blocks deletions and replacements and verifies network topology, exposure rules, CloudTrail coverage and validation, audit-bucket controls, standard log groups, encrypted EC2 root volumes, and IMDSv2. When enabled, it also checks Flow Log coverage, required Config rules, and the Security Hub subscription. Destruction uses its own plan/apply flow.

**Troubleshooting.** The plan workflow can print selected OIDC claims before assuming the plan role. It decodes claims locally and never prints the JWT.

**Before using the workflows:**

1. Apply the separate OIDC Terraform root with authorized AWS credentials.
2. Configure the three role-ARN repository variables and the backend variables.
3. Configure reviewers and branch restrictions on the `terraform-plan`, `terraform-apply`, and `terraform-destroy` environments (repository settings, not created by Terraform).
4. Set the OIDC root's `aws_region` to match the region selected in the workflows.

---

## Quick start

**Prerequisites:** Terraform 1.10+, an AWS account in `us-east-1`, temporary AWS credentials for the initial bootstrap/OIDC setup, a globally unique S3 state bucket name, and an email address for budget alerts. Use the GitHub Actions OIDC workflows for ongoing operations, and never put AWS access keys in GitHub Actions.

Commands use PowerShell. On macOS or Linux, use `cd` and `cp` instead of `Set-Location` and `Copy-Item`, with forward slashes.

> [!IMPORTANT]
> **Cost approval gate.** No Terraform plan is a cost estimate. Before any apply, review the exact plan, estimate charges with the AWS Pricing Calculator (compute and Windows licensing, EBS, public IPv4, network traffic, CloudWatch ingestion/storage, S3, optional services), and obtain explicit approval. The USD 5 Budget alert is not a spending cap.

### 1. Bootstrap remote state

```powershell
Set-Location terraform\bootstrap-state
Copy-Item terraform.tfvars.example terraform.tfvars
# Set a globally unique state bucket name and region.
terraform init
terraform fmt -check -recursive
terraform validate
terraform plan -out=bootstrap.tfplan
terraform show -no-color bootstrap.tfplan
# The state bucket can incur storage/request charges. Apply only after
# reviewing the plan, estimating costs, and receiving explicit approval:
terraform apply bootstrap.tfplan
```

Keep the bootstrap's local state in a protected location. The state bucket is protected from destruction and is not part of lab teardown.

### 2. Configure and review the lab plan

```powershell
Set-Location ..
Copy-Item backend.hcl.example backend.hcl
Copy-Item environments\dev\terraform.tfvars.example environments\dev\terraform.tfvars
# Set the state bucket/region and budget_alert_email.
# Enable only the intended honeypot and set explicit listener CIDRs.
terraform init -backend-config=backend.hcl
terraform fmt -check -recursive
terraform validate
terraform plan -var-file=environments\dev\terraform.tfvars -out=tfplan
terraform show -no-color tfplan
```

Review the full plan and listener exposure, estimate costs separately, obtain approval, then apply only the exact plan you reviewed.

To enable the optional security baseline, set `enable_vpc_flow_logs`, `enable_aws_config`, and `enable_security_hub` to `true` in the dev variable file. GuardDuty is controlled independently by `enable_guardduty`.

### 3. Tear down

**GitHub Actions:** run **Terraform Destroy Plan**, review its artifact, then run **Apply Reviewed Terraform Destroy Plan** with that run ID and the `DESTROY` confirmation. The protected `terraform-destroy` environment must approve.

**Local (authorized):**

```powershell
terraform plan -destroy -var-file=environments\dev\terraform.tfvars -out=tfplan
terraform show -no-color tfplan
# Apply only the exact reviewed plan after explicit approval:
terraform apply tfplan
```

The destroy workflow does not remove the OIDC root or the bootstrap state bucket. Audit data must be retained or removed through a separately authorized process (the destroy role cannot delete audit objects). After teardown, verify EC2 instances, EBS volumes and snapshots, public IPv4 addresses, log groups, optional security services, S3 audit objects, and the AWS bill for residual charges.

> [!CAUTION]
> Never commit generated `.tfvars` files, backend configuration with private details, state files, plans, credentials, or account-specific sensitive data.

---

## Cost management

**Defaults that limit spend:** honeypots off; GuardDuty, Security Hub, AWS Config, and Flow Logs off; no NAT Gateway or load balancer; 7-day log retention. Optional services require an explicit variable or workflow input.

- Budget alerts (USD 5 monthly) do not cap spending or stop resources.
- Stopping an EC2 instance does not remove EBS storage, snapshots, S3 objects, logs, or every public IPv4 charge.
- **AWS Config:** charges accrue per configuration item and rule evaluation. The recorder uses `all_supported`, so cost scales with resource count and change rate.
- **GuardDuty:** usage-based on CloudTrail event volume, Flow Log and DNS data analyzed, and enabled protection plans. Charges can continue while instances are stopped.
- **Security Hub:** pay-as-you-go based on monitored resources and plans; connected services may bill separately.
- **VPC Flow Logs:** CloudWatch ingestion, storage, and retention; traffic volume drives cost.
- Do not infer Free Tier eligibility; it depends on account, offer terms, region, and usage.
- Review the destroy plan before teardown, then check for residual billable resources.

---

## Known limitations

- **Single account, single region.** A `us-east-1` foundation, not an Organizations or Control Tower landing zone (no multiple accounts, SCPs, delegated security account, or cross-account log archive).
- **Evidence is point-in-time.** No AWS-backed plan or fresh live telemetry test was run during the latest repository validation (local STS credentials were invalid), so the runtime evidence above is historical.
- **No cost modeling.** The repo does not derive AWS cost from Terraform plans.
- **External configuration.** GitHub environment reviewers and branch restrictions, repository variables, AWS OIDC trust, and account settings must be configured and verified outside the workflow files.
- **Manual detections.** The nine queries are saved definitions, not scheduled detections. Windows parsing must be validated against the target AMI's actual events.
- **Exposure and egress.** Listeners are intentionally public when configured, and outbound TCP 443 is not restricted to AWS endpoints.
- **Local state roots.** The OIDC and bootstrap roots use separate local state. Protect and back it up; the lab S3 backend does not cover it.
- **Residual audit storage.** Audit objects are protected from normal destroy permissions, so teardown can leave the bucket and its data, and storage charges, until retention expires or a separate cleanup is performed.

---

## Validation status

Status as of 2026-12-01. Repository implementation and static validation are not substitutes for live AWS evidence.

### Verified

| Evidence | Scope and limits |
|---|---|
| Terraform formatting and backend-free init/validate for main, bootstrap, and OIDC roots; 29 Python tests; Checkov 3.4.13 (305 passed, 0 failed, 52 skipped); workflow YAML parsing; `git diff --check` | Static validation only; no AWS-backed plan, deployment, cost estimate, or live telemetry run |
| EC2 screenshot: three instances Running, 3/3 status checks | Names truncated; point-in-time |
| Cowrie session in CloudWatch | One session; not continuous health or other source CIDRs |
| Web POST in `/honeypot/dev/web/access` | One request; contains field names, not values |
| Three healthy Windows heartbeats, two from the scheduled task | Not continuous health |
| Windows Security and Sysmon events (IDs 1, 3, 11, 22) on the Terraform-built instance | Reported samples; not complete coverage |
| TCP 3389 and 445 show the single `/32` operator CIDR | Allow-list at inspection time; no negative CIDR testing |
| 4625 regex parsed the source across three five-minute bins (`Showing 3 of 15 matched`) | Confirms parsing and aggregation |
| `windows-rdp-brute-force` threshold returned two rows (9 and 8 failures) | Confirms parsing, grouping, and `>= 5` threshold on real events; not an alert test |
| SSM account lifecycle: four `net` commands succeeded | Security Events 4720, 4732, 4733, 4726 expected but not verified in CloudWatch |

### Not yet verified

| Area | Status |
|---|---|
| Live IAM Access Analyzer and deployed-role behavior | Static policy checks and offline tests pass; live behavior unverified |
| Deployed network state | Three isolated VPCs and plan guards tested; live routes and security groups not re-inspected |
| CloudTrail delivery and digest validation | Configuration checked statically; live delivery not run |
| AWS Config, GuardDuty, Security Hub | Opt-in; behavior unverified |
| GitHub environment protections and OIDC execution | Workflow contracts tested; actual protections not verified here |
| Remaining eight Logs Insights queries | Definitions and offline wiring tests only; no live runs |
| Deployment evidence for every integration | **Incomplete.** Evidence covers selected historical workload events, not every landing-zone integration or optional service |

---

## Repository layout

```text
terraform/
  bootstrap-state/       # Separate S3 backend bucket bootstrap
  github-oidc/           # Separate local-state OIDC provider and plan/apply/destroy roles
  environments/dev/      # Development composition and example variables
  modules/
    README.md            # Module responsibilities, contracts, state/provider boundaries
    networking/          # Isolated VPCs, routes, security groups
    iam/                 # EC2 profiles, log permissions, reusable bounded OIDC roles
    linux-honeypot/      # Cowrie EC2 component
    web-honeypot/        # Flask decoy EC2 component
    windows-honeypot/    # Windows EC2 and telemetry configuration
    monitoring/          # CloudWatch log groups and saved queries
    security/            # CloudTrail, budget, alarms, optional security services
detections/
  cloudwatch-logs-insights/   # Saved query definitions and query guide
.github/workflows/            # CI, plan, apply, and destroy workflows
docs/deployment-evidence/     # Redacted EC2, Linux, web, and Windows runtime evidence
```

---

## Skills demonstrated

- Designing isolated, intentionally exposed decoy environments in AWS
- Building reusable, bounded Terraform modules
- Least-privilege IAM: permission boundaries, instance profiles, keyless CI/CD via OIDC
- Centralizing host and application telemetry with bounded retention
- Turning investigation goals into version-controlled Logs Insights queries and validating them on real events
- Protecting Terraform state and separating plan, apply, and teardown
- Policy-as-code guardrails: Checkov, plan-JSON guards, IAM Access Analyzer
- Weighing cost, operational risk, public exposure, and evidence requirements

---

## Author

**Oludemi Joshua**
Cybersecurity · Cloud Security · Blue Team · Security Automation

Building practical security solutions across cloud infrastructure, identity, monitoring, and security engineering.# Terraform Honeypot Lab

**Deception-based threat detection on AWS: three isolated decoys, centralized telemetry, version-controlled hunting queries, and a keyless CI/CD pipeline. All of it is Terraform.**

![Terraform](https://img.shields.io/badge/Terraform-1.10%2B-7B42BC?logo=terraform&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-EC2%20%7C%20CloudWatch%20%7C%20CloudTrail-FF9900?logo=amazonaws&logoColor=white)
![CI](https://img.shields.io/badge/CI-Checkov%20%7C%20IAM%20Access%20Analyzer-2563eb)
![Auth](https://img.shields.io/badge/CI%20auth-GitHub%20OIDC%20%28no%20static%20keys%29-0ea5e9)
![Status](https://img.shields.io/badge/telemetry-Linux%20%7C%20Web%20%7C%20Windows-2ea44f)

`Cloud Security` · `AWS` · `Terraform` · `Detection Engineering` · `Blue Team` · `IaC` · `DevSecOps`

> **Looking for the 60-second version?** Read [At a glance](#at-a-glance), then jump to [Proof it works](#proof-it-works).

---

## At a glance

| | |
|---|---|
| **What it is** | An opt-in AWS lab that deploys SSH, web, and RDP decoys, collects their telemetry, and gives an analyst the queries to investigate it. |
| **Why it matters** | It covers the full security-engineering loop: *build, expose deliberately, observe, detect, govern, tear down.* |
| **Isolation** | One VPC per decoy. No peering, no NAT, no load balancer. Private subnets have no default route. |
| **Deployment security** | GitHub Actions assumes separate plan, apply, and destroy roles through OIDC. Roles are permission-bounded and gated by protected environments. |
| **Assurance** | 29 offline tests, a plan-time security guard, and a Checkov scan (305 passed, 0 failed, 52 skipped). |
| **Verified end to end** | Controlled attacks reached CloudWatch for Cowrie, the web form, RDP failed logons (Event 4625), and Sysmon. A saved Logs Insights brute-force query returned results on real events. |

> [!WARNING]
> **This lab costs money and intentionally exposes hosts to the internet.** EC2, EBS, public IPv4, log ingestion and storage, S3, alarms, data transfer, and optional security services all bill. The AWS Budget sends alerts; it does **not** cap spending. Review the exact plan, exposure, and cost before you apply anything.

---

## Contents

- [Architecture](#architecture)
- [Proof it works](#proof-it-works)
- [Honeypot components](#honeypot-components)
- [Detection engineering](#detection-engineering)
- [Security design](#security-design)
- [CI/CD](#cicd)
- [Quick start](#quick-start)
- [Cost management](#cost-management)
- [Known limitations](#known-limitations)
- [Validation status](#validation-status)
- [Repository layout](#repository-layout)
- [Skills demonstrated](#skills-demonstrated)

---

## Architecture

Four planes, one flow: **untrusted traffic** hits **isolated decoys**, which emit **telemetry** that feeds **detection**, while a **governance** layer and a **keyless deployment pipeline** keep the whole thing auditable and reproducible.

```mermaid
%%{init: {
  "theme": "base",
  "themeVariables": {
    "fontFamily": "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
    "fontSize": "14px",
    "lineColor": "#64748b",
    "primaryTextColor": "#0f172a"
  },
  "flowchart": { "curve": "basis", "nodeSpacing": 35, "rankSpacing": 70, "htmlLabels": true }
}}%%
flowchart LR
  NET(["🌐 <b>PUBLIC INTERNET</b><br/>scanners · brute-forcers · bots"])

  subgraph DECOY["① DECOY PLANE &nbsp;·&nbsp; 3 isolated VPCs &nbsp;·&nbsp; no peering &nbsp;·&nbsp; no NAT"]
    LNX["🐧 <b>Cowrie SSH</b><br/>TCP 22<br/>shell-session capture"]
    WEB["🕸️ <b>Flask web decoy</b><br/>TCP 80<br/>WordPress · .env · admin lures<br/>honeytokens"]
    WIN["🪟 <b>Windows Server</b><br/>RDP 3389 · SMB 445 (opt-in)<br/>Security · Sysmon · PowerShell"]
  end

  subgraph TELE["② TELEMETRY PLANE"]
    CWL[("☁️ <b>CloudWatch Logs</b><br/>Cowrie JSON · web access JSON<br/>Windows XML · heartbeats")]
  end

  subgraph DETECT["③ DETECTION PLANE"]
    QRY["🔎 <b>9 Logs Insights queries</b><br/>SSH · web · RDP · PowerShell<br/>privilege · log-clearing · admin"]
    ALM["🚨 <b>Alarms</b><br/>EC2 status · heartbeat"]
  end

  subgraph GOV["④ GOVERNANCE PLANE"]
    TRAIL["📜 <b>CloudTrail</b><br/>multi-region · log validation"]
    AUD[("🗄️ <b>S3 audit bucket</b><br/>versioned · encrypted<br/>90-day lifecycle")]
    BUD["💵 <b>AWS Budget</b><br/>spend alerts"]
    OPT["🛡️ <b>Opt-in</b><br/>GuardDuty · Security Hub<br/>Config · VPC Flow Logs"]
  end

  subgraph CTRL["⚙️ CONTROL PLANE &nbsp;·&nbsp; keyless CI/CD"]
    GH["🐙 <b>GitHub Actions</b><br/>plan · apply · destroy<br/>protected environments"]
    OIDC{{"🔑 <b>IAM OIDC</b><br/>short-lived credentials"}}
    ROLES["👤 <b>3 scoped roles</b><br/>plan · apply · destroy<br/>permission-boundary capped"]
    TF["🧱 <b>Terraform</b><br/>reviewed plan only"]
    STATE[("🔒 <b>S3 remote state</b><br/>native lock · prevent_destroy")]
  end

  NET -- "CIDR allow-list<br/>per-decoy security group" --> LNX
  NET -- "CIDR allow-list" --> WEB
  NET -- "CIDR allow-list" --> WIN

  LNX -- "CloudWatch Agent" --> CWL
  WEB -- "CloudWatch Agent" --> CWL
  WIN -- "CloudWatch Agent" --> CWL

  CWL --> QRY
  CWL --> ALM
  TRAIL --> AUD

  GH -- "OIDC token<br/>environment claim" --> OIDC --> ROLES --> TF
  TF <--> STATE
  TF -. "provisions" .-> DECOY
  TF -. "provisions" .-> TELE
  TF -. "provisions" .-> GOV

  classDef ext fill:#0f172a,stroke:#0f172a,color:#f8fafc,stroke-width:2px
  classDef decoy fill:#fff7ed,stroke:#ea580c,color:#431407,stroke-width:2px
  classDef tele fill:#ecfeff,stroke:#0891b2,color:#083344,stroke-width:2px
  classDef detect fill:#fefce8,stroke:#ca8a04,color:#422006,stroke-width:2px
  classDef gov fill:#ecfdf5,stroke:#059669,color:#064e3b,stroke-width:2px
  classDef ctrl fill:#f5f3ff,stroke:#7c3aed,color:#2e1065,stroke-width:2px

  class NET ext
  class LNX,WEB,WIN decoy
  class CWL tele
  class QRY,ALM detect
  class TRAIL,AUD,BUD,OPT gov
  class GH,OIDC,ROLES,TF,STATE ctrl

  style DECOY fill:#fffaf5,stroke:#fdba74,stroke-width:2px,color:#9a3412
  style TELE fill:#f0fdff,stroke:#67e8f9,stroke-width:2px,color:#155e75
  style DETECT fill:#fffef0,stroke:#fde047,stroke-width:2px,color:#854d0e
  style GOV fill:#f0fdf4,stroke:#86efac,stroke-width:2px,color:#166534
  style CTRL fill:#faf5ff,stroke:#c4b5fd,stroke-width:2px,color:#5b21b6
```

### Design decisions

| Decision | Detail | Trade-off |
|---|---|---|
| One VPC per decoy | No peering; separate subnets and security groups | More resources to manage |
| No NAT Gateway or load balancer | Lower cost, fewer moving parts | Instances use public IPv4 addresses |
| Egress limited to TCP 443 | Reaches CloudWatch and Systems Manager | Destinations are **not** restricted to AWS endpoints, so arbitrary HTTPS egress remains a containment risk |
| CIDR-gated listeners | Ingress rules exist only for enabled decoys and listed CIDRs | Broad CIDRs mean internet-wide exposure |
| Systems Manager for admin | `AmazonSSMManagedInstanceCore` attached when enabled | Requires SSM to be enabled |
| OIDC roles per action | Separate plan, apply, and destroy roles with environment claims | Trust conditions and environment protections must be configured outside Terraform |
| Separate OIDC Terraform state | `terraform/github-oidc/` uses its own local state | Local state must be protected separately from CI state |

### Defaults

These are starter values, not a description of the deployed dev environment.

| Component | Purpose | Example default |
|---|---|---|
| Linux EC2 | Cowrie SSH decoy | Disabled |
| Web EC2 | Flask decoy | Disabled |
| Windows EC2 | RDP decoy with Sysmon and PowerShell telemetry | Disabled |
| SMB listener | Optional Windows TCP 445 exposure | Disabled |
| CloudWatch Logs | Application, host, and health logs | 7-day retention |
| CloudTrail + S3 | Multi-region management-event trail with integrity validation | Enabled; 90-day object lifecycle |
| GuardDuty, Security Hub, AWS Config, VPC Flow Logs | Optional findings, configuration recording, flow metadata | Disabled |
| AWS Budget | Monthly spend notifications | Enabled, USD 5 threshold |

---

## Proof it works

The strongest claim a lab can make is "I attacked it and the telemetry showed up." This one has controlled-test evidence for each decoy.

**Validated detection path (Windows RDP):**

```mermaid
%%{init: {"theme":"base","themeVariables":{"fontFamily":"ui-monospace, Menlo, Consolas, monospace","fontSize":"13px"}}}%%
flowchart LR
  A["🖥️ mstsc<br/>failed logon"] --> B["🛡️ TCP 3389<br/>allow-list"]
  B --> C["🪟 Security<br/>Event 4625"]
  C --> D["📡 CloudWatch<br/>Agent"]
  D --> E["☁️ /honeypot/dev/<br/>windows/security"]
  E --> F["🔎 Logs Insights<br/>failures &ge; 5 / 5 min"]
  F --> G["✅ 2 rows<br/>9 and 8 failures"]

  classDef step fill:#f8fafc,stroke:#475569,color:#0f172a,stroke-width:1.5px
  classDef win fill:#ecfdf5,stroke:#059669,color:#064e3b,stroke-width:2px
  class A,B,C,D,E,F step
  class G win
```

| Decoy | What was tested | Observed result |
|---|---|---|
| **Cowrie (Linux)** | One controlled SSH session | Full event chain in `/honeypot/dev/linux/cowrie`, from `session.connect` through `session.closed`, including four `command.input` events |
| **Flask (web)** | One controlled form POST to `/wp-login.php` | Event in `/honeypot/dev/web/access` with `form_fields: ["log","pwd"]`, `credential_submission: true`, and the `wordpress_admin_probe` honeytoken. Values are never logged |
| **Windows heartbeat** | Scheduled health task | Three healthy events in `/honeypot/dev/health/windows`, two from the scheduled task |
| **Windows Security + Sysmon** | Rebuilt, Terraform-created instance | Security events and Sysmon Event IDs 1, 3, 11, and 22 delivered, with no manual patching |
| **Windows RDP failed logons** | Three controlled `mstsc` attempts | Event 4625 delivered for each attempt (logon type 3, NTLM) |
| **`windows-rdp-brute-force` query** | Run against real 4625 events | XML parsing and source grouping worked; the `>= 5` threshold returned exactly two rows (9 and 8 failures) from the test source |

**Scope of the evidence.** These are point-in-time samples that verify the event paths for those specific requests. They do not establish continuous health, complete event coverage, negative testing of other source CIDRs, or alarm behavior. See [Validation status](#validation-status).

<details>
<summary><b>Linux Cowrie runtime evidence</b></summary>

The captured session (2026-11-20 UTC) includes `cowrie.session.connect`, `cowrie.client.version`, `cowrie.client.kex`, `cowrie.login.success`, `cowrie.client.size`, `cowrie.session.params`, four `cowrie.command.input` events, `cowrie.log.closed`, and `cowrie.session.closed`. The terminal shows `whoami`, `uname -a`, `ls`, and `exit`. Identifying fields and submitted credentials are redacted.

![Redacted Cowrie shell session showing the test commands](docs/deployment-evidence/cowrie-session-transcript-redacted.png)

![Redacted CloudWatch event names for connection, client version, and key exchange](docs/deployment-evidence/cowrie-cloudwatch-handshake-redacted.png)

![Redacted CloudWatch event names for login, commands, TTY close, and session close](docs/deployment-evidence/cowrie-cloudwatch-session-events-redacted.png)

</details>

<details>
<summary><b>Web honeypot runtime evidence</b></summary>

A WordPress-style login form and a controlled POST to `/wp-login.php`, observed in `/honeypot/dev/web/access`. The event records `method: POST`, `form_fields: ["log", "pwd"]`, `credential_submission: true`, and the `wordpress_admin_probe` honeytoken. Field names are logged, **not** submitted values. The screenshot is a sanitized composite.

![Sanitized web honeypot form and CloudWatch POST event](docs/deployment-evidence/web-cloudwatch-post-redacted.png)

</details>

<details>
<summary><b>Windows heartbeat evidence</b></summary>

Three `windows-honeypot` events with `status: healthy` in `/honeypot/dev/health/windows` on 2026-11-20 (UTC): one manual trigger at about 12:08 UTC and two scheduled-task runs at about 12:11 and 12:16 UTC. Each arrived roughly five seconds after its payload timestamp.

![Redacted Windows healthy heartbeat events in CloudWatch](docs/deployment-evidence/windows-heartbeat-cloudwatch-redacted.png)

</details>

<details>
<summary><b>Windows Security and Sysmon evidence</b></summary>

The rebuilt Windows instance was created by Terraform without manual patching. CloudWatch received Security and Sysmon telemetry, with observed Sysmon Event IDs 1 (Process Create), 3 (Network Connection), 11 (File Create), and 22 (DNS Query). The Event ID 1 stream included creation of `write-health.ps1` at 13:17:53 UTC, and the screenshot shows an Event ID 3 at 13:18:46 UTC. Instance, host, and network identifiers are omitted.

![Sanitized Windows Sysmon event evidence summary](docs/deployment-evidence/windows-sysmon-events-redacted.png)

</details>

<details>
<summary><b>Windows ingress allow-list validation</b></summary>

The Windows security group shows TCP 3389 and TCP 445 with a single `/32` operator source CIDR. This confirms the allow-list at inspection time and why controlled attempts could reach the host. It does not prove RDP/SMB authentication succeeded or test other source addresses.

![Redacted Windows security-group rules for TCP 3389 and 445](docs/deployment-evidence/windows-ingress-allow-list-redacted.png)

</details>

<details>
<summary><b>Windows failed RDP logon (Event 4625) evidence</b></summary>

Three controlled `mstsc` attempts produced Event ID 4625 in CloudWatch at 07:13:50, 07:14:00, and 07:14:08 UTC. The XML records show the failed account `fakeadmin`, logon type 3 (network), NTLM authentication, and the test source address.

The fixed XML regex was validated in Logs Insights: it parsed `src_ip` from the single-quoted XML and returned one source across three five-minute bins (07:10, 07:20, 07:30 UTC), with status `Showing 3 of 15 matched`. With `filter failures >= 5` enabled, the query scanned 223 Security records and returned exactly two rows: 07:30 UTC with 9 failures and 07:50 UTC with 8 failures.

![Redacted CloudWatch failed-RDP logon XML summary](docs/deployment-evidence/windows-rdp-4625-cloudwatch-redacted.png)

![Redacted 4625 account and network details](docs/deployment-evidence/windows-rdp-4625-details-redacted.png)

![Redacted 4625 event metadata and authentication details](docs/deployment-evidence/windows-rdp-4625-event-redacted.png)

![Redacted CloudWatch Logs Insights showing three bins and 15 matched 4625 events](docs/deployment-evidence/windows-rdp-4625-logs-insights-redacted.png)

![Redacted CloudWatch Logs Insights showing two RDP brute-force rows](docs/deployment-evidence/windows-rdp-brute-force-validated-redacted.png)

</details>

<details>
<summary><b>Windows account lifecycle test (command execution only)</b></summary>

A controlled SSM transcript shows a test account being created, added to Administrators, removed, and deleted (`net user` / `net localgroup`). SSM reported `Success` for all four commands and the temporary parameter file was deleted. The expected Security events are 4720, 4732, 4733, and 4726. This confirms command execution; it does **not** confirm those events reached CloudWatch or that the account-activity query matched them.

![Sanitized PowerShell and SSM account lifecycle evidence](docs/deployment-evidence/windows-account-lifecycle-ssm-redacted.png)

</details>

---

## Honeypot components

| Decoy | Simulates | Telemetry |
|---|---|---|
| **Cowrie** (Linux) | SSH server on TCP 22 | Cowrie JSON events, host logs, heartbeat |
| **Flask app** (Linux) | WordPress, `.env`, and admin paths on TCP 80 | JSON access logs, honeytoken hits |
| **Windows Server** | RDP on TCP 3389 (SMB 445 optional) | Security, System, Sysmon, PowerShell events |

### Cowrie SSH honeypot

Runs Cowrie as a decoy on TCP 22 (not an administration service) and forwards its JSON event log, host logs, and a health heartbeat to CloudWatch Logs.

### Flask web honeypot

Serves HTTP on TCP 80 with routes that mimic common WordPress, `.env`, and admin probes. It logs JSON request events and honeytoken indicators. Form logging records submitted field names and a credential-submission flag, **not** raw passwords.

### Windows RDP honeypot

Exposes an RDP decoy only when enabled and allowed by explicit CIDRs. SMB is a separate opt-in. This is the most expensive component because of compute and licensing costs.

**Telemetry when enabled:**

- Windows Security and System event collection
- Sysmon process, network, file, DNS, and selected registry events
- PowerShell script-block logging
- CloudWatch Agent forwarding for Windows events and health records

**Agent integrity.** The CloudWatch Agent MSI is pinned to version `1.300074.1b2005`. Bootstrap verifies the expected SHA-256 (`3891c26f477cc47cf1b3965b18ffb25532b67e4534b60f692cb6605b6bee1577`) before installing. The package's Authenticode signature was reported valid, signed by Amazon Web Services, Inc.

> [!NOTE]
> Public listener exposure is intentional for every decoy. Avoid broad CIDRs unless internet-wide exposure is deliberate. Exposure can lead to host compromise, outbound abuse, and log-ingestion and data-transfer charges.

---

## Detection engineering

Nine version-controlled CloudWatch Logs Insights queries support manual investigation. Terraform saves the definitions; it does not schedule them or open incidents. Run them in Logs Insights over a time range you choose.

| Query | Source | Focus |
|---|---|---|
| [`cowrie-ssh-brute-force.sql`](detections/cloudwatch-logs-insights/cowrie-ssh-brute-force.sql) | Cowrie JSON | Failed SSH logins grouped by source |
| [`cowrie-command-execution.sql`](detections/cloudwatch-logs-insights/cowrie-command-execution.sql) | Cowrie JSON | Commands entered in shell sessions |
| [`cowrie-post-exploitation.sql`](detections/cloudwatch-logs-insights/cowrie-post-exploitation.sql) | Cowrie JSON | Download/execute, persistence, evasion, credential-file patterns |
| [`web-path-scanning.sql`](detections/cloudwatch-logs-insights/web-path-scanning.sql) | Flask access JSON | Repeated honeytoken and 404 path probes |
| [`windows-rdp-brute-force.sql`](detections/cloudwatch-logs-insights/windows-rdp-brute-force.sql) | Windows Security XML | Failed logons with a parsed source IP |
| [`windows-suspicious-powershell.sql`](detections/cloudwatch-logs-insights/windows-suspicious-powershell.sql) | PowerShell and Sysmon XML | Suspicious PowerShell and evasion strings |
| [`windows-privilege-escalation.sql`](detections/cloudwatch-logs-insights/windows-privilege-escalation.sql) | Windows Security/System XML | Special privileges, service installs, scheduled tasks |
| [`windows-event-log-clearing.sql`](detections/cloudwatch-logs-insights/windows-event-log-clearing.sql) | Windows Security/System XML | Event-log clearing and related commands |
| [`windows-admin-activity.sql`](detections/cloudwatch-logs-insights/windows-admin-activity.sql) | Windows Security XML | Privileged logons, account/group changes, lockouts, audit-policy changes |

**Validation scope.** Of the nine queries, `windows-rdp-brute-force` has been run against real events (see [Proof it works](#proof-it-works)). The other eight are consistent with the configured event sources at the repository level, but their saved-query results and XML parsing across all configured channels still need runtime validation.

See the [query guide](detections/cloudwatch-logs-insights/README.md) for details and limitations. Restrict access to Cowrie logs, since attempted credentials may be recorded, and keep retention short.

---

## Security design

### Governance baseline

- **Region lock.** Deployment is restricted to `us-east-1`. Terraform variable validation, workflow region choices, a state-region preflight, and the reviewed-plan guard reject other regions. The bootstrap-state and OIDC roots enforce the same.
- **Tagging.** Taggable resources inherit `Project`, `Environment`, `ManagedBy`, and `DataClassification` from their provider. The OIDC role module rejects missing or empty governance tags, and the plan guard checks required keys and values.
- **Encryption and access.** S3 state and audit buckets use server-side encryption, public-access blocking, and TLS-only policies. EC2 root volumes are encrypted, and CloudWatch Logs uses its AWS-managed at-rest encryption.
- **Automated checks.** CI runs a pinned Checkov scan, Terraform format and validate across the main, bootstrap, and OIDC roots, the plan security guard, and IAM policy validation. IAM policies are also validated with IAM Access Analyzer in the reviewed-plan workflow.

### Single-account security baseline

This is not an AWS Organizations landing zone. It does not create accounts, OUs, SCPs, delegated administrators, or a log-archive account.

- **VPC Flow Logs** (opt-in): accepted and rejected flow metadata for each decoy VPC, delivered to a dedicated log group. No packet payloads.
- **AWS Config** (opt-in): records supported resources and evaluates managed rules for CloudTrail, log validation, public S3 access, root/IAM-user MFA, and encrypted EBS. Enabling Flow Logs also enables `VPC_FLOW_LOGS_ENABLED`.
- **Security Hub** (opt-in): subscribes to AWS Foundational Security Best Practices v1.0.0, with findings forwarded to the alert topic. Intentional honeypot exposure may generate findings; triage them against the documented exposure design rather than suppressing blindly.
- **GuardDuty**: independently controlled by `enable_guardduty`.

These controls are regional except for account-level checks, and they do not replace Organizations governance, cross-account monitoring, incident response, or a production security review.

### Centralized logging and audit integrity

- CloudTrail records all read and write management events, including global service events, across regions. Log-file validation is on, and delivery targets the `cloudtrail/` S3 prefix.
- The audit bucket uses S3-managed encryption, enforced bucket-owner ownership, all four Block Public Access settings, and a TLS-only policy. CloudTrail permissions are limited to its exact trail ARN and source account; AWS Config receives a separate, source-account-scoped write path when enabled.
- Versioning is on. Current and noncurrent versions expire after `audit_log_retention_days` (90 by default). Lab EC2 instances and GitHub deployment roles have **no read access** to audit objects; analyst access must come from a separately authorized identity.
- Application, host, health, and optional Flow Logs use `STANDARD` log groups with finite retention (7 days by default).
- The plan guard checks these settings as configuration, which is not proof of live delivery. After deployment, verify with `aws cloudtrail get-trail-status` and `aws cloudtrail validate-logs`.

### Network foundation

- Each decoy has its own VPC, internet gateway, public honeypot subnet, isolated private subnet, route tables, and security group. No peering, transit gateway, or inter-decoy connectivity exists.
- The public route table has only an internet-gateway default route. Public IPs are assigned explicitly to enabled decoys; subnet auto-assign is off. The private route table has no routes and is not attached to a workload.
- Listener rules (TCP 22, 80, 3389, optional 445) exist only for enabled decoys and configured CIDRs (empty by default). The only egress rule is TCP 443 to IPv4 destinations; destinations are not restricted to AWS endpoints.
- The VPC CIDR must be a canonical IPv4 /16 through /20. The plan guard checks the expected three-VPC topology, subnet and route separation, explicit ingress, HTTPS-only egress, and absence of peering.
- Each isolated VPC's default security group is managed with no ingress or egress rules.

### Terraform remote state

Created by the separate `terraform/bootstrap-state/` stack with server-side encryption, versioning, public-access blocking, a TLS-only policy, native S3 locking (`use_lockfile`), and `prevent_destroy`, so teardown never removes it.

### IAM

- EC2 instance roles grant CloudWatch log-delivery permissions for the configured log groups. When Systems Manager is enabled, `AmazonSSMManagedInstanceCore` is attached.
- Instance and Flow Logs roles carry customer-managed permissions boundaries. The Config role uses `AWS_ConfigRole` as its boundary. The deployment policy requires these exact boundaries.
- The optional Flow Logs and Config roles are trust-restricted to this account and region.
- The [`terraform/github-oidc/`](terraform/github-oidc/) root provisions the GitHub OIDC provider and three roles through the reusable [`terraform/modules/iam/oidc-role/`](terraform/modules/iam/oidc-role/) module:

| Role | Trusts | Permissions |
|---|---|---|
| `honeypot-soc-dev-github-plan` | `terraform-plan` environment only | Scoped read access, state read, lock-file operations |
| `honeypot-soc-dev-github-apply` | `terraform-apply` environment only | Create/update for lab resources |
| `honeypot-soc-dev-github-destroy` | `terraform-destroy` environment only | Separate destroy permissions |

- Every deployment role has a permissions boundary. Apply and destroy roles explicitly deny changes to all three roles and the OIDC provider.
- To stay within IAM quotas, the apply role splits permissions between an inline policy and a customer-managed policy; the destroy role uses an inline policy. Plan validation checks the 6,144-character managed-policy limit and the 10,240-character aggregate inline limit.
- The apply role can pass only the instance, Config, and Flow Logs roles to their matching services, cannot alter their boundaries, and cannot read audit objects. The destroy role explicitly denies deleting lab bucket objects.
- IAM Access Analyzer validates rendered trust and identity policies, and a local guard rejects broad wildcard write actions.
- No long-lived AWS access keys are used. Set the repository variables `AWS_PLAN_ROLE_ARN`, `AWS_APPLY_ROLE_ARN`, and `AWS_DESTROY_ROLE_ARN` from the OIDC Terraform outputs. Required reviewers and branch restrictions must be configured on each GitHub environment. Human admin and auditor roles are intentionally deferred.

For module responsibilities, contracts, and state boundaries, see the [Terraform module guide](terraform/modules/README.md).

---

## CI/CD

Workflows authenticate to AWS with GitHub Actions OIDC: short-lived credentials, no stored access keys.

| Workflow | Purpose |
|---|---|
| [`terraform-ci.yml`](.github/workflows/terraform-ci.yml) | Checkov scan, formatting, backend-free init, validation, plan/IAM guards, telemetry-contract tests |
| [`terraform-plan-apply.yml`](.github/workflows/terraform-plan-apply.yml) | Validates rendered IAM policies with Access Analyzer, then produces a plan artifact for review (never applies) |
| [`terraform-apply.yml`](.github/workflows/terraform-apply.yml) | Applies the exact saved plan after confirmation and provenance checks |
| [`terraform-destroy.yml`](.github/workflows/terraform-destroy.yml) | Creates a separate destroy plan for review |
| [`terraform-destroy-apply.yml`](.github/workflows/terraform-destroy-apply.yml) | Applies the reviewed destroy plan after confirmation and provenance checks |

**Provenance.** Apply and destroy-apply verify the source workflow run, commit, run attempt, region, state backend, and SHA-256 digest of the downloaded plan *before* assuming their OIDC roles.

**Plan guard.** Normal apply plans are checked from Terraform's rendered JSON. The guard blocks deletions and replacements and verifies network topology, exposure rules, CloudTrail coverage and validation, audit-bucket controls, standard log groups, encrypted EC2 root volumes, and IMDSv2. When enabled, it also checks Flow Log coverage, required Config rules, and the Security Hub subscription. Destruction uses its own plan/apply flow.

**Troubleshooting.** The plan workflow can print selected OIDC claims before assuming the plan role. It decodes claims locally and never prints the JWT.

**Before using the workflows:**

1. Apply the separate OIDC Terraform root with authorized AWS credentials.
2. Configure the three role-ARN repository variables and the backend variables.
3. Configure reviewers and branch restrictions on the `terraform-plan`, `terraform-apply`, and `terraform-destroy` environments (repository settings, not created by Terraform).
4. Set the OIDC root's `aws_region` to match the region selected in the workflows.

---

## Quick start

**Prerequisites:** Terraform 1.10+, an AWS account in `us-east-1`, temporary AWS credentials for the initial bootstrap/OIDC setup, a globally unique S3 state bucket name, and an email address for budget alerts. Use the GitHub Actions OIDC workflows for ongoing operations, and never put AWS access keys in GitHub Actions.

Commands use PowerShell. On macOS or Linux, use `cd` and `cp` instead of `Set-Location` and `Copy-Item`, with forward slashes.

> [!IMPORTANT]
> **Cost approval gate.** No Terraform plan is a cost estimate. Before any apply, review the exact plan, estimate charges with the AWS Pricing Calculator (compute and Windows licensing, EBS, public IPv4, network traffic, CloudWatch ingestion/storage, S3, optional services), and obtain explicit approval. The USD 5 Budget alert is not a spending cap.

### 1. Bootstrap remote state

```powershell
Set-Location terraform\bootstrap-state
Copy-Item terraform.tfvars.example terraform.tfvars
# Set a globally unique state bucket name and region.
terraform init
terraform fmt -check -recursive
terraform validate
terraform plan -out=bootstrap.tfplan
terraform show -no-color bootstrap.tfplan
# The state bucket can incur storage/request charges. Apply only after
# reviewing the plan, estimating costs, and receiving explicit approval:
terraform apply bootstrap.tfplan
```

Keep the bootstrap's local state in a protected location. The state bucket is protected from destruction and is not part of lab teardown.

### 2. Configure and review the lab plan

```powershell
Set-Location ..
Copy-Item backend.hcl.example backend.hcl
Copy-Item environments\dev\terraform.tfvars.example environments\dev\terraform.tfvars
# Set the state bucket/region and budget_alert_email.
# Enable only the intended honeypot and set explicit listener CIDRs.
terraform init -backend-config=backend.hcl
terraform fmt -check -recursive
terraform validate
terraform plan -var-file=environments\dev\terraform.tfvars -out=tfplan
terraform show -no-color tfplan
```

Review the full plan and listener exposure, estimate costs separately, obtain approval, then apply only the exact plan you reviewed.

To enable the optional security baseline, set `enable_vpc_flow_logs`, `enable_aws_config`, and `enable_security_hub` to `true` in the dev variable file. GuardDuty is controlled independently by `enable_guardduty`.

### 3. Tear down

**GitHub Actions:** run **Terraform Destroy Plan**, review its artifact, then run **Apply Reviewed Terraform Destroy Plan** with that run ID and the `DESTROY` confirmation. The protected `terraform-destroy` environment must approve.

**Local (authorized):**

```powershell
terraform plan -destroy -var-file=environments\dev\terraform.tfvars -out=tfplan
terraform show -no-color tfplan
# Apply only the exact reviewed plan after explicit approval:
terraform apply tfplan
```

The destroy workflow does not remove the OIDC root or the bootstrap state bucket. Audit data must be retained or removed through a separately authorized process (the destroy role cannot delete audit objects). After teardown, verify EC2 instances, EBS volumes and snapshots, public IPv4 addresses, log groups, optional security services, S3 audit objects, and the AWS bill for residual charges.

> [!CAUTION]
> Never commit generated `.tfvars` files, backend configuration with private details, state files, plans, credentials, or account-specific sensitive data.

---

## Cost management

**Defaults that limit spend:** honeypots off; GuardDuty, Security Hub, AWS Config, and Flow Logs off; no NAT Gateway or load balancer; 7-day log retention. Optional services require an explicit variable or workflow input.

- Budget alerts (USD 5 monthly) do not cap spending or stop resources.
- Stopping an EC2 instance does not remove EBS storage, snapshots, S3 objects, logs, or every public IPv4 charge.
- **AWS Config:** charges accrue per configuration item and rule evaluation. The recorder uses `all_supported`, so cost scales with resource count and change rate.
- **GuardDuty:** usage-based on CloudTrail event volume, Flow Log and DNS data analyzed, and enabled protection plans. Charges can continue while instances are stopped.
- **Security Hub:** pay-as-you-go based on monitored resources and plans; connected services may bill separately.
- **VPC Flow Logs:** CloudWatch ingestion, storage, and retention; traffic volume drives cost.
- Do not infer Free Tier eligibility; it depends on account, offer terms, region, and usage.
- Review the destroy plan before teardown, then check for residual billable resources.

---

## Known limitations

- **Single account, single region.** A `us-east-1` foundation, not an Organizations or Control Tower landing zone (no multiple accounts, SCPs, delegated security account, or cross-account log archive).
- **Evidence is point-in-time.** No AWS-backed plan or fresh live telemetry test was run during the latest repository validation (local STS credentials were invalid), so the runtime evidence above is historical.
- **No cost modeling.** The repo does not derive AWS cost from Terraform plans.
- **External configuration.** GitHub environment reviewers and branch restrictions, repository variables, AWS OIDC trust, and account settings must be configured and verified outside the workflow files.
- **Manual detections.** The nine queries are saved definitions, not scheduled detections. Windows parsing must be validated against the target AMI's actual events.
- **Exposure and egress.** Listeners are intentionally public when configured, and outbound TCP 443 is not restricted to AWS endpoints.
- **Local state roots.** The OIDC and bootstrap roots use separate local state. Protect and back it up; the lab S3 backend does not cover it.
- **Residual audit storage.** Audit objects are protected from normal destroy permissions, so teardown can leave the bucket and its data, and storage charges, until retention expires or a separate cleanup is performed.

---

## Validation status

Status as of 2026-12-01. Repository implementation and static validation are not substitutes for live AWS evidence.

### Verified

| Evidence | Scope and limits |
|---|---|
| Terraform formatting and backend-free init/validate for main, bootstrap, and OIDC roots; 29 Python tests; Checkov 3.4.13 (305 passed, 0 failed, 52 skipped); workflow YAML parsing; `git diff --check` | Static validation only; no AWS-backed plan, deployment, cost estimate, or live telemetry run |
| EC2 screenshot: three instances Running, 3/3 status checks | Names truncated; point-in-time |
| Cowrie session in CloudWatch | One session; not continuous health or other source CIDRs |
| Web POST in `/honeypot/dev/web/access` | One request; contains field names, not values |
| Three healthy Windows heartbeats, two from the scheduled task | Not continuous health |
| Windows Security and Sysmon events (IDs 1, 3, 11, 22) on the Terraform-built instance | Reported samples; not complete coverage |
| TCP 3389 and 445 show the single `/32` operator CIDR | Allow-list at inspection time; no negative CIDR testing |
| 4625 regex parsed the source across three five-minute bins (`Showing 3 of 15 matched`) | Confirms parsing and aggregation |
| `windows-rdp-brute-force` threshold returned two rows (9 and 8 failures) | Confirms parsing, grouping, and `>= 5` threshold on real events; not an alert test |
| SSM account lifecycle: four `net` commands succeeded | Security Events 4720, 4732, 4733, 4726 expected but not verified in CloudWatch |

### Not yet verified

| Area | Status |
|---|---|
| Live IAM Access Analyzer and deployed-role behavior | Static policy checks and offline tests pass; live behavior unverified |
| Deployed network state | Three isolated VPCs and plan guards tested; live routes and security groups not re-inspected |
| CloudTrail delivery and digest validation | Configuration checked statically; live delivery not run |
| AWS Config, GuardDuty, Security Hub | Opt-in; behavior unverified |
| GitHub environment protections and OIDC execution | Workflow contracts tested; actual protections not verified here |
| Remaining eight Logs Insights queries | Definitions and offline wiring tests only; no live runs |
| Deployment evidence for every integration | **Incomplete.** Evidence covers selected historical workload events, not every landing-zone integration or optional service |

---

## Repository layout

```text
terraform/
  bootstrap-state/       # Separate S3 backend bucket bootstrap
  github-oidc/           # Separate local-state OIDC provider and plan/apply/destroy roles
  environments/dev/      # Development composition and example variables
  modules/
    README.md            # Module responsibilities, contracts, state/provider boundaries
    networking/          # Isolated VPCs, routes, security groups
    iam/                 # EC2 profiles, log permissions, reusable bounded OIDC roles
    linux-honeypot/      # Cowrie EC2 component
    web-honeypot/        # Flask decoy EC2 component
    windows-honeypot/    # Windows EC2 and telemetry configuration
    monitoring/          # CloudWatch log groups and saved queries
    security/            # CloudTrail, budget, alarms, optional security services
detections/
  cloudwatch-logs-insights/   # Saved query definitions and query guide
.github/workflows/            # CI, plan, apply, and destroy workflows
docs/deployment-evidence/     # Redacted EC2, Linux, web, and Windows runtime evidence
```

---

## Skills demonstrated

- Designing isolated, intentionally exposed decoy environments in AWS
- Building reusable, bounded Terraform modules
- Least-privilege IAM: permission boundaries, instance profiles, keyless CI/CD via OIDC
- Centralizing host and application telemetry with bounded retention
- Turning investigation goals into version-controlled Logs Insights queries and validating them on real events
- Protecting Terraform state and separating plan, apply, and teardown
- Policy-as-code guardrails: Checkov, plan-JSON guards, IAM Access Analyzer
- Weighing cost, operational risk, public exposure, and evidence requirements

---

## Author

**Oludemi Joshua**
Cybersecurity · Cloud Security · Blue Team · Security Automation

Building practical security solutions across cloud infrastructure, identity, monitoring, and security engineering.
