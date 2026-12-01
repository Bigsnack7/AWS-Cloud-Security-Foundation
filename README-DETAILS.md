# Terraform Honeypot Lab V2 — Technical Guide

> Looking for the one-minute project overview? Start at the [project summary](README.md).

**Isolated, opt-in AWS honeypots with centralized logging, audit trails, and analyst-ready investigation queries, all provisioned with Terraform.**

![Terraform](https://img.shields.io/badge/Terraform-1.10%2B-7B42BC?logo=terraform&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-EC2%20%7C%20CloudWatch%20%7C%20CloudTrail-FF9900?logo=amazonaws&logoColor=white)
![Status](https://img.shields.io/badge/status-Linux%2C%20web%20and%20Windows%20telemetry-2ea44f)

`Cloud Security` · `AWS` · `Terraform` · `Infrastructure as Code` · `SOC Engineering` · `Detection Engineering`

> [!WARNING]
> **Deployment and test status:** The operator reports that the Linux Cowrie, web,
> and Windows decoys are deployed and enabled. A supplied
> [EC2 screenshot](docs/deployment-evidence/ec2-instances-running.png) shows three
> instances Running with 3/3 status checks; the Name column is truncated. In a
> controlled Linux SSH session, Cowrie events were observed in
> `/honeypot/dev/linux/cowrie` from connection through session close. A separate
> controlled web form submission appears in `/honeypot/dev/web/access` with the
> expected POST, field-name, credential-submission, and honeytoken metadata. These
> tests verify the event paths for those requests only. Three healthy Windows
> heartbeat events, including two scheduled-task runs, were also observed in
> CloudWatch. On the rebuilt, Terraform-created Windows instance, Windows Security
> and Sysmon events were also observed in CloudWatch, including Sysmon Event IDs 1,
> 3, 11, and 22. These samples verify the reported event paths, not saved-query
> results or ongoing health. Three controlled RDP failed-logon attempts were then
> confirmed end to end: Windows Security Event ID 4625 arrived in CloudWatch at
> 07:13:50, 07:14:00 and 07:14:08 UTC with source address 102.88.166.24.
> This validates RDP ingress, the allow-list, Security-channel collection, the
> CloudWatch Agent and XML delivery for the attempts. The same 4625 pipeline was
> later validated through the `windows-rdp-brute-force` Logs Insights query:
> the `>= 5` threshold returned two bins, 07:30 with 9 failures and 07:50 with
> 8 failures, both from `102.88.166.24`.
>
> **This lab can cost money and expose hosts to the internet.** EC2, EBS, public
> IPv4, log ingestion and storage, S3, alarms, data transfer, and optional
> security services all bill, and Free Tier eligibility depends on your account.
> The AWS Budget sends alerts; it does **not** cap spending. Review the exact plan,
> exposure, and cost before you apply anything.

## Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Honeypot components](#honeypot-components)
- [Detection engineering](#detection-engineering)
- [Linux Cowrie runtime evidence](#linux-cowrie-runtime-evidence)
- [Web honeypot runtime evidence](#web-honeypot-runtime-evidence)
- [Windows heartbeat runtime evidence](#windows-heartbeat-runtime-evidence)
- [Windows Security and Sysmon runtime evidence](#windows-security-and-sysmon-runtime-evidence)
- [Windows ingress allow-list validation](#windows-ingress-allow-list-validation)
- [Windows failed RDP logon evidence](#windows-failed-rdp-logon-evidence)
- [Windows account lifecycle test](#windows-account-lifecycle-test)
- [Security design](#security-design)
- [CI/CD](#cicd)
- [Cost management](#cost-management)
- [Known limitations](#known-limitations)
- [Validation status](#validation-status)
- [Repository layout](#repository-layout)
- [Skills demonstrated](#skills-demonstrated)

## Overview

The lab demonstrates an end-to-end security monitoring workflow around three
optional decoys:

| Decoy | What it simulates | Telemetry |
|---|---|---|
| **Cowrie** (Linux) | SSH server on TCP 22 | Cowrie JSON events, host logs, heartbeat |
| **Flask app** (Linux) | WordPress, `.env`, and admin paths on TCP 80 | JSON access logs, honeytoken hits |
| **Windows Server** | RDP on TCP 3389 (SMB 445 optional) | Security, System, Sysmon, and PowerShell events |

**Key properties**

- **Opt-in starter configuration.** The example variables leave honeypot instances
  and optional security services disabled. The deployed dev environment is reported
  enabled; see the deployment and runtime evidence below.
- **Isolated.** Each decoy gets its own VPC and security group, plus a public honeypot subnet and a private subnet with no default route or NAT. There is no peering between decoys.
- **Explicit exposure.** Listener ingress exists only for enabled decoys and only for CIDRs you list in `honeypot_ingress_cidrs` (default: empty).
- **No public management access.** SSH/RDP are decoy listeners only; no administrative SSH or RDP rules are created. AWS Systems Manager is the intended admin path.
- **Default network deny.** Each isolated VPC's AWS-created default security group is managed with no ingress or egress rules; decoys use separate listener security groups.
- **Centralized logging.** CloudWatch Logs collects decoy telemetry (7-day default retention) and CloudTrail records AWS management events.
- **Opt-in account security baseline.** VPC Flow Logs, AWS Config managed rules, and the AWS Foundational Security Best Practices Security Hub standard are available without changing the existing default deployment.
- **Short-lived GitHub deployments.** GitHub Actions assumes separate plan and apply roles through AWS IAM OIDC federation, with no long-lived AWS access keys in workflows.
- **Analyst-led investigation.** Nine saved CloudWatch Logs Insights queries support manual hunting. They are not scheduled detections or alert rules.

## Architecture

```mermaid
flowchart LR
  Internet((Public Internet))

  subgraph CICD["GitHub Actions / Deployment"]
    direction TB
    Repo["Terraform-Honeypot_Lab"]
    PlanEnv["Plan workflows<br/>terraform-plan environment"]
    ApplyEnv["Apply workflow<br/>terraform-apply environment"]
    DestroyEnv["Destroy apply<br/>terraform-destroy environment"]
  end

  subgraph Identity["AWS Identity Federation"]
    direction TB
    OIDC["IAM OIDC Provider<br/>token.actions.githubusercontent.com"]
    PlanRole["Plan Role<br/>Read + state lock"]
    ApplyRole["Apply Role<br/>Scoped create/update"]
    DestroyRole["Destroy Role<br/>Separate teardown permissions"]
  end

  subgraph AWS["AWS Account / us-east-1"]
    direction TB

    subgraph StateLayer["State and Governance"]
      direction TB
      State[("S3 Remote State<br/>honeypot-soc/dev.tfstate<br/>S3 native lock file")]
      Audit[("Private S3 Audit Bucket")]
      Trail["CloudTrail"]
      Budget["AWS Budget"]
      Optional["GuardDuty / Security Hub / Config"]
    end

    subgraph Honeypots["Isolated Honeypot VPCs"]
      direction TB
      subgraph LinuxVPC["Linux VPC"]
        Cowrie["Cowrie EC2<br/>TCP 22<br/>Public honeypot subnet"]
        LinuxPrivate["Private subnet<br/>No default route"]
      end
      subgraph WebVPC["Web VPC"]
        Web["Flask EC2<br/>TCP 80<br/>Public honeypot subnet"]
        WebPrivate["Private subnet<br/>No default route"]
      end
      subgraph WindowsVPC["Windows VPC"]
        Windows["Windows EC2<br/>RDP 3389 / SMB 445<br/>Public honeypot subnet"]
        WindowsPrivate["Private subnet<br/>No default route"]
      end
    end

    subgraph Monitoring["Detection and Operations"]
      direction TB
      Logs[("CloudWatch Logs")]
      Queries["Logs Insights Queries"]
      Alarms["EC2 and Heartbeat Alarms"]
    end
  end

  Internet -->|CIDR-gated listeners| Cowrie
  Internet -->|CIDR-gated listeners| Web
  Internet -->|CIDR-gated listeners| Windows

  Repo --> PlanEnv
  Repo --> ApplyEnv
  Repo --> DestroyEnv
  PlanEnv -->|Environment OIDC claim| OIDC
  ApplyEnv -->|Environment OIDC claim| OIDC
  DestroyEnv -->|Environment OIDC claim| OIDC
  OIDC --> PlanRole
  OIDC --> ApplyRole
  OIDC --> DestroyRole
  PlanRole -->|Read state and manage lock| State
  ApplyRole -->|Apply reviewed plan| AWS
  DestroyRole -->|Apply reviewed destroy plan| AWS

  Cowrie -->|Cowrie / host logs| Logs
  Web -->|Access / honeytoken logs| Logs
  Windows -->|Security / Sysmon / PowerShell| Logs
  Logs --> Queries
  Logs --> Alarms
  Trail --> Audit
  classDef external fill:#f8fafc,stroke:#64748b,stroke-width:2px,color:#0f172a
  classDef ci fill:#eff6ff,stroke:#2563eb,stroke-width:2px,color:#172554
  classDef identity fill:#f5f3ff,stroke:#7c3aed,stroke-width:2px,color:#2e1065
  classDef compute fill:#fff7ed,stroke:#ea580c,stroke-width:2px,color:#431407
  classDef data fill:#ecfdf5,stroke:#059669,stroke-width:2px,color:#064e3b
  classDef operations fill:#fefce8,stroke:#ca8a04,stroke-width:2px,color:#422006

  class Internet external
  class Repo,PlanEnv,ApplyEnv,DestroyEnv ci
  class OIDC,PlanRole,ApplyRole,DestroyRole identity
  class Cowrie,Web,Windows compute
  class State,Audit,Logs data
  class Trail,Budget,Optional,Queries,Alarms operations

  style CICD fill:#f8fafc,stroke:#94a3b8,stroke-width:1px
  style Identity fill:#faf5ff,stroke:#a78bfa,stroke-width:1px
  style AWS fill:#f8fafc,stroke:#64748b,stroke-width:2px
  style StateLayer fill:#f0fdf4,stroke:#86efac,stroke-width:1px
  style Honeypots fill:#fffaf5,stroke:#fdba74,stroke-width:1px
  style Monitoring fill:#fefce8,stroke:#fde047,stroke-width:1px
  style LinuxVPC fill:#ffffff,stroke:#fdba74,stroke-width:1px
  style WebVPC fill:#ffffff,stroke:#fdba74,stroke-width:1px
  style WindowsVPC fill:#ffffff,stroke:#fdba74,stroke-width:1px
```

### Design decisions

| Decision | Detail | Trade-off |
|---|---|---|
| Separate VPC per decoy | No peering; independent subnets and security groups | More resources to manage |
| No NAT Gateway or load balancer | Lower cost and fewer moving parts | Instances use public IPv4 addresses |
| Egress limited to TCP 443 | Lets instances reach CloudWatch and Systems Manager | Destinations are **not** restricted to AWS endpoints, so arbitrary HTTPS egress remains a containment risk |
| CIDR-gated listeners | Ingress rules are created only when a decoy is enabled and CIDRs are set | Broad CIDRs mean Internet-wide exposure |
| Systems Manager for admin | Attaches `AmazonSSMManagedInstanceCore` when enabled | Requires SSM to be enabled |
| GitHub Actions OIDC roles | Separate plan, apply, and destroy roles use environment claims and short-lived credentials | Trust conditions and review environment protection still require external AWS/GitHub configuration |
| Separate OIDC Terraform state | `terraform/github-oidc/` uses local state and does not share the honeypot state | Local state must be protected and handled separately from CI state |

### Defaults

| Component | Purpose | Example default |
|---|---|---|
| Linux EC2 | Cowrie SSH decoy | Disabled |
| Web EC2 | Flask decoy | Disabled |
| Windows EC2 | RDP decoy with Sysmon and PowerShell telemetry | Disabled |
| SMB listener | Optional Windows TCP 445 exposure | Disabled |
| CloudWatch Logs | Application, host, and health logs | 7-day retention |
| CloudTrail + S3 | Multi-region management-event audit trail with integrity validation | Enabled; 90-day object lifecycle |
| GuardDuty, Security Hub, AWS Config | Optional findings and configuration recording | Disabled |
| AWS Budget | Monthly spend notifications | Enabled, USD 5 threshold |

These are starter values, not a description of the deployed dev environment. The
operator reports all three honeypot instances enabled; the EC2 screenshot linked
above shows three running instances.

The optional security baseline is disabled by default to avoid unreviewed account
changes and service charges. To enable it in the dev variable file, set
`enable_vpc_flow_logs`, `enable_aws_config`, and `enable_security_hub` to `true`;
GuardDuty remains independently controlled by `enable_guardduty`. The reviewed
Terraform plan workflow exposes the same Flow Logs toggle.

## Quick start

**Prerequisites:** Terraform 1.10+, an AWS account in the approved `us-east-1`
region, temporary AWS credentials for the initial bootstrap/OIDC setup, a
globally unique S3 state bucket name, and an email address for budget alerts.
Prefer the GitHub Actions OIDC workflows for ongoing lab plan/apply/destroy
operations; never put AWS access keys in GitHub Actions.

Commands below use PowerShell. On macOS or Linux, use `cd` and `cp` instead of
`Set-Location` and `Copy-Item`, and forward slashes in paths.

**Cost approval gate:** No Terraform plan is a cost estimate. Before any apply,
review the exact plan, estimate the expected charges for the selected resources
and runtime using the AWS Pricing Calculator, and obtain explicit approval.
Include compute and Windows licensing, EBS, public IPv4, network traffic,
CloudWatch ingestion/storage, S3, and any optional services. Do not rely on the
USD 5 Budget alert as a spending cap.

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
# reviewing its plan, estimating costs, and receiving explicit approval:
terraform apply bootstrap.tfplan
```

Keep the bootstrap's local state in a protected location. The state bucket is
protected from destruction and is not part of lab teardown.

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

Review the full plan and listener exposure. Separately estimate costs; Terraform
does not calculate AWS charges. Obtain explicit approval, then apply only the
exact plan reviewed. For the OIDC workflow setup and protected environment
requirements, see [CI/CD](#cicd).

### 3. Tear down

For GitHub Actions, run the separate **Terraform Destroy Plan** workflow, review
its artifact, then run **Apply Reviewed Terraform Destroy Plan** with that run ID
and the required `DESTROY` confirmation. The protected `terraform-destroy`
environment must approve the job.

For an authorized local teardown:

```powershell
terraform plan -destroy -var-file=environments\dev\terraform.tfvars -out=tfplan
terraform show -no-color tfplan
# Apply only the exact reviewed plan after explicit approval:
terraform apply tfplan
```

The lab destroy workflow does not destroy the separate GitHub OIDC root or the
bootstrap state bucket. The state bucket has `prevent_destroy`. Audit data and
its bucket must be retained or removed through a separately authorized process;
the destroy role cannot delete audit objects, and a non-empty bucket cannot be
force-deleted. After teardown, verify EC2 instances, EBS volumes/snapshots,
public IPv4 addresses, CloudWatch log groups, optional security services, S3
audit objects, and the AWS bill for residual charges.

> [!CAUTION]
> Never commit generated `.tfvars` files, backend configuration containing private
> details, state files, plans, credentials, or account-specific sensitive data.

## Honeypot components

### Cowrie SSH honeypot (Linux)

Runs Cowrie as a decoy on TCP 22 (not an administration service) and forwards its
JSON event log, host logs, and a service-health heartbeat to CloudWatch Logs.
The [captured runtime evidence](#linux-cowrie-runtime-evidence) shows a controlled
SSH session reaching the Cowrie log group.

### Flask web honeypot

Serves HTTP on TCP 80 with routes that mimic common WordPress, `.env`, and admin
probes. It logs JSON request events and honeytoken indicators. Form logging records
submitted field names and a credential-submission flag, **not** raw passwords. The
[runtime evidence](#web-honeypot-runtime-evidence) shows one controlled POST logged
with its field names and WordPress honeytoken.

### Windows RDP honeypot

Exposes an RDP decoy only when enabled and allowed by explicit CIDRs. SMB is a
separate opt-in. This is the most expensive component because of higher compute and
licensing costs.

The [Windows heartbeat evidence](#windows-heartbeat-runtime-evidence) confirms that
the health task ran on schedule and its healthy status reached CloudWatch. That
heartbeat evidence alone does not demonstrate full Windows Security, System, Sysmon,
or PowerShell event coverage; separate [Windows Security and Sysmon runtime
evidence](#windows-security-and-sysmon-runtime-evidence) documents the observed
Security and Sysmon events.

**Telemetry when enabled:**

- Windows Security and System event collection
- Sysmon process, network, file, DNS, and selected registry events
- PowerShell script-block logging
- CloudWatch Agent forwarding for Windows events and service-health records

**Agent integrity.** The CloudWatch Agent MSI is pinned to version
`1.300074.1b2005`. Bootstrap checks the expected SHA-256
(`3891c26f477cc47cf1b3965b18ffb25532b67e4534b60f692cb6605b6bee1577`) before
installing. The package's Authenticode signature was reported valid, signed by
Amazon Web Services, Inc. This verifies the package only; it is not evidence of a
Windows deployment.

> [!NOTE]
> Public listener exposure is intentional for every decoy. Avoid broad CIDRs unless
> Internet-wide exposure is deliberate. Exposure can lead to host compromise,
> outbound abuse, and log-ingestion and data-transfer charges.

## Detection engineering

Nine version-controlled CloudWatch Logs Insights queries support manual
investigation. Terraform saves the definitions; it does not schedule them or open
incidents. Run them in CloudWatch Logs Insights over a time range you choose.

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

The Cowrie and web queries expect JSON fields emitted by those applications.
Windows queries parse XML event records inside CloudWatch Agent log messages. The
queries and configured event sources are consistent at the repository level. The
captured Cowrie session and web POST event verify delivery for those test requests,
and Windows heartbeat, Security, and Sysmon evidence verifies delivery for the
reported samples. These observations do not verify saved query results, broad event
coverage, or ongoing health. Windows query results and XML parsing across the
configured event channels still need runtime validation.

See the [query guide](detections/cloudwatch-logs-insights/README.md) for details and
limitations. Restrict access to Cowrie logs, since attempted credentials may be
recorded, and keep retention short.

## Linux Cowrie runtime evidence

The supplied CloudWatch output captures one controlled SSH session dated
2026-11-20 (UTC). Its event chain includes `cowrie.session.connect`,
`cowrie.client.version`, `cowrie.client.kex`, `cowrie.login.success`,
`cowrie.client.size`, `cowrie.session.params`, four `cowrie.command.input` events,
`cowrie.log.closed`, and `cowrie.session.closed`. The associated terminal view shows
the commands `whoami`, `uname -a`, `ls`, and `exit`.

This evidence supports that Cowrie accepted the test connection, recorded the
session events, and that the CloudWatch Agent delivered the Cowrie JSON log for
this session to `/honeypot/dev/linux/cowrie`. It also demonstrates a successful
connection from the configured test source. It is not a negative test of other
source CIDRs, proof that every allow-list edge case works, or a test of alarms and
saved query output. The screenshots have identifying fields and submitted
credentials redacted.

**Interactive Cowrie session**

![Redacted Cowrie shell session showing the test commands](docs/deployment-evidence/cowrie-session-transcript-redacted.png)

**CloudWatch connection and handshake events**

![Redacted CloudWatch event names for connection, client version, and key exchange](docs/deployment-evidence/cowrie-cloudwatch-handshake-redacted.png)

**CloudWatch login, command, and session-close events**

![Redacted CloudWatch event names for login, commands, TTY close, and session close](docs/deployment-evidence/cowrie-cloudwatch-session-events-redacted.png)

## Web honeypot runtime evidence

The supplied screenshot shows the WordPress-style login form and a controlled POST
to `/wp-login.php` observed in the `/honeypot/dev/web/access` CloudWatch log group.
The event records `method: POST`, `form_fields: ["log", "pwd"]`,
`credential_submission: true`, and the `wordpress_admin_probe` honeytoken. The log
records submitted field names, **not** the submitted values, so credentials are not
included in this evidence.

This confirms the form-submission event path for the demonstrated request only. It
does not establish sustained health, behavior for every route or request type,
saved-query results, or any Windows behavior (see the Windows evidence below). The
screenshot is a sanitized composite:
request values and identifying network/instance details are omitted.

![Sanitized web honeypot form and CloudWatch POST event](docs/deployment-evidence/web-cloudwatch-post-redacted.png)

## Windows heartbeat runtime evidence

The supplied CloudWatch output contains three `windows-honeypot` events with
`status: healthy` in `/honeypot/dev/health/windows` on 2026-11-20 (UTC). One was
manually triggered at about 12:08 UTC; the other two were generated by the scheduled
task at about 12:11 and 12:16 UTC. Each event arrived in CloudWatch approximately
five seconds after the timestamp recorded in the heartbeat payload.

This confirms the Windows health check ran unattended on the demonstrated schedule
and that its heartbeat reached CloudWatch promptly for these samples. By itself,
this heartbeat evidence does not establish continuous health, other Windows event
collection, or the results of Windows Logs Insights queries. The screenshot omits
the instance identifier.

![Redacted Windows healthy heartbeat events in CloudWatch](docs/deployment-evidence/windows-heartbeat-cloudwatch-redacted.png)

## Windows Security and Sysmon runtime evidence

The operator reports that the rebuilt Windows instance was created by Terraform
without manual patching. CloudWatch received Windows Security and Sysmon telemetry;
the observed Sysmon event IDs include 1 (Process Create), 3 (Network Connection),
11 (File Create), and 22 (DNS Query). The Event ID 1 stream included creation of
`write-health.ps1` at 13:17:53 UTC, and the supplied screenshot shows a Sysmon
Event ID 3 network-connection event at 13:18:46 UTC.

This evidence supports that the Terraform-built instance and CloudWatch Agent
delivered the demonstrated health and Windows event samples, including activity
from the heartbeat script. It does not establish complete event coverage, validate
the saved Windows Logs Insights query results, or prove ongoing health. The
sanitized evidence summary distinguishes the Event ID 3 visible in the screenshot
from the additional event IDs reported in the accompanying validation. Instance,
host, and network identifiers are omitted.

![Sanitized Windows Sysmon event evidence summary](docs/deployment-evidence/windows-sysmon-events-redacted.png)

### Windows ingress allow-list validation

The Windows security group was inspected after configuring the RDP and SMB
listener CIDRs. The AWS output reports both TCP 3389 and TCP 445 with
`102.88.166.24/32` as the ingress source.

This confirms that only the demonstrated source CIDR was present for each listener
rule at the time of inspection. It also confirms that controlled connection attempts
from `102.88.166.24/32` could reach the Windows host because the source had an
explicit allow-list entry. It does not demonstrate which application responded, prove
successful RDP or SMB authentication, or validate ingress behavior from other source
addresses. The security-group identifier and command details are omitted from the
sanitized evidence.

![Redacted Windows security-group rules for TCP 3389 and 445](docs/deployment-evidence/windows-ingress-allow-list-redacted.png)

### Windows failed RDP logon evidence

Three controlled `mstsc` attempts generated Windows Security Event ID 4625
(An account failed to log on). CloudWatch logs received the three events at
07:13:50, 07:14:00 and 07:14:08 UTC. The XML event records identify the
workstation `OLUDEMI24`, the failed account `fakeadmin`, logon type 3 (network),
NTLM authentication and source network address `102.88.166.24`.

Together with the confirmed TCP 3389 allow-list rule, this demonstrates the full
sample path:

`mstsc` attempt → TCP 3389 allow-list entry → Windows Security 4625 event →
CloudWatch Agent → XML record in `/honeypot/dev/windows/security`.

The evidence confirms failed-logon collection for these specific attempts. It does
not prove successful RDP authentication or ongoing logon coverage. The saved RDP
brute-force query does, however, require and apply a threshold of five failures
from the same source within a five-minute window.

The fixed XML regex was also validated directly in CloudWatch Logs Insights.
It parsed `src_ip` from the single-quoted XML and returned one source
(`102.88.166.24`; truncated visually in the table) in three five-minute bins:
07:10, 07:20 and 07:30 UTC. The status reported `Showing 3 of 15 matched`,
meaning three displayed source/bin rows represented 15 matched failed-logon
records in the selected query range. This validates the source-IP parsing and
five-minute aggregation even though the screenshot's table labels the IP column
with an ellipsis.

With the `filter failures >= 5` threshold enabled, the query was validated against
223 scanned Security records. It returned exactly two rows: 07:30 UTC with 9
failures and 07:50 UTC with 8 failures. Both rows are from
`102.88.166.24`, which is shown in full in the chart legend. This confirms that
XML parsing, source grouping and the five-failure threshold all work on real
4625 events.

**CloudWatch 4625 XML summary**

![Redacted CloudWatch failed-RDP logon XML summary](docs/deployment-evidence/windows-rdp-4625-cloudwatch-redacted.png)

**Failed account and source details**

![Redacted 4625 account and network details](docs/deployment-evidence/windows-rdp-4625-details-redacted.png)

**Windows event metadata and failure explanation**

![Redacted 4625 event metadata and authentication details](docs/deployment-evidence/windows-rdp-4625-event-redacted.png)

**CloudWatch Logs Insights source and time-bin aggregation**

![Redacted CloudWatch Logs Insights showing three bins and 15 matched 4625 events](docs/deployment-evidence/windows-rdp-4625-logs-insights-redacted.png)

**Validated `>= 5` brute-force threshold**

![Redacted CloudWatch Logs Insights showing two RDP brute-force rows](docs/deployment-evidence/windows-rdp-brute-force-validated-redacted.png)

### Windows account lifecycle test

The supplied PowerShell/SSM transcript shows a controlled test account lifecycle:

1. `net user honeytest "<test-password>" /add` created the local account.
2. `net localgroup Administrators honeytest /add` added the account to the local
   Administrators group.
3. `net localgroup Administrators honeytest /delete` removed the account from the
   Administrators group.
4. `net user honeytest /delete` deleted the local account.

The SSM invocation reported `Success` for all four commands, and the temporary
parameter file `ssm-params.json` was deleted. The expected Windows Security event
sequence is Event ID 4720 (user created), 4732 (member added to a security-enabled
local group), 4733 (member removed from a security-enabled local group), and 4726
(user deleted). This confirms the command execution on the test instance; it does
not by itself confirm that all four Security events reached CloudWatch or that the
Windows account-activity Logs Insights query produced matching results.

![Sanitized PowerShell and SSM account lifecycle evidence](docs/deployment-evidence/windows-account-lifecycle-ssm-redacted.png)

## Security design

### Governance baseline

- The deployment is restricted to **us-east-1**. Terraform variable validation,
  workflow region choices, a state-region preflight, and the reviewed-plan guard
  reject other regions. The bootstrap-state and GitHub OIDC roots enforce the
  same region.
- Taggable managed resources inherit `Project`, `Environment`, `ManagedBy`, and
  `DataClassification` tags from their root provider. The state and OIDC roots
  use the same required keys with state/security-specific classifications; the
  reusable OIDC role module rejects missing or empty governance tags. The plan
  guard checks the required tag keys and values on supported resources.
- S3 state and audit buckets use server-side encryption, public-access blocking,
  and TLS-only policies. EC2 root volumes are encrypted, and CloudWatch Logs
  uses its AWS-managed at-rest encryption. The plan guard checks these resource
  controls and the existing explicit CIDR-gated honeypot listener rules.
- CI runs a pinned Checkov Terraform scan, Terraform formatting and validation
  for the root stack (including its development composition), bootstrap, and OIDC roots,
  the plan security guard, and IAM policy validation. IAM policies are also
  validated with AWS IAM Access Analyzer in the reviewed-plan workflow.

### Single-account security baseline

This extension strengthens the existing account and is not an AWS Organizations
landing zone: it does not create accounts, organizational units, service control
policies, delegated administrators, or a separate log-archive account.

- **VPC Flow Logs** (opt-in) capture accepted and rejected network-flow metadata
  for each isolated honeypot VPC and deliver it to a dedicated CloudWatch log group.
  Logs use the configured CloudWatch retention period; flow records do not contain
  packet payloads.
- **AWS Config** (opt-in) records supported resources in the configured region and
  evaluates managed checks for CloudTrail, CloudTrail log validation, public S3
  access, root/IAM-user MFA, and encrypted EBS volumes. Enabling VPC Flow Logs also
  enables the `VPC_FLOW_LOGS_ENABLED` check. Config recording and rule evaluations
  incur AWS charges.
- **Security Hub** (opt-in) subscribes the account and region to AWS Foundational
  Security Best Practices v1.0.0; findings are forwarded to the existing alert
  topic. Intentional honeypot exposure may generate findings and should be
  triaged against the lab's documented exposure design rather than suppressed
  blindly.
- **GuardDuty** remains an independently enabled detector. Enable the services
  deliberately and review findings, retention, and estimated costs before apply.

These controls are regional except for account-level checks. Deploy and validate
the baseline in every region that must be covered. They do not replace AWS
Organizations governance, centralized cross-account monitoring, incident
response, or a production security review.

### Centralized logging and audit integrity

- CloudTrail records all read and write management events, including global
  service events, across regions. Log-file validation is enabled and delivery
  targets the dedicated `cloudtrail/` S3 prefix.
- The audit bucket uses S3-managed server-side encryption, enforced bucket-owner
  ownership, all four S3 Block Public Access settings, and a TLS-only bucket
  policy. CloudTrail's ACL-check and object-write permissions are limited to its
  exact trail ARN and source account; AWS Config receives a separate,
  source-account-scoped write path when enabled.
- S3 versioning is enabled. Current and noncurrent audit object versions expire
  after `audit_log_retention_days` (90 days by default). The lab's EC2 instance
  and GitHub deployment roles have no read permission to audit objects; access
  for analysts must come from a separately authorized identity.
- Application, host, health, and optional VPC Flow Logs use CloudWatch Logs
  `STANDARD` groups with the configured finite retention (7 days by default)
  and `Name`/`LogClass` tags. CloudWatch Logs encrypts data at rest with its
  service-managed key; the lab does not provision a customer-managed KMS key.
- The normal-apply plan guard checks management-event selectors, CloudTrail
  integrity/logging settings, bucket ownership, encryption, public-access
  blocking, TLS policy, service delivery scope, versioning, lifecycle retention,
  and CloudWatch retention/class/tags. These are configuration checks, not
  proof of live delivery. After deployment, verify `IsLogging` and delivery
  status with `aws cloudtrail get-trail-status`, and verify digest integrity
  with `aws cloudtrail validate-logs` over the required trail and time range.

### Network foundation

- Each decoy retains its own VPC, internet gateway, public honeypot subnet,
  isolated private subnet, route tables, and security group. No VPC peering,
  transit-gateway attachment, or other inter-decoy connectivity is configured.
- The public subnet route table has only its internet-gateway default route.
  Decoy instances explicitly receive public addresses when enabled; public-IP
  auto-assignment remains disabled on both subnet types. The private subnet route
  table has no configured routes, NAT gateway, or internet path and is not
  currently attached to a workload.
- Security groups use standalone listener rules for TCP 22, 80, 3389, and
  optional 445, only for enabled decoys and configured source CIDRs (empty by
  default). These are honeypot listeners, not administration access. The only
  egress rule is TCP 443 to IPv4 destinations for SSM, CloudWatch, and bootstrap;
  HTTPS destinations are not restricted to AWS endpoints.
- The VPC CIDR must be a canonical IPv4 /16 through /20, supporting the current
  /24 subnet allocation. The plan guard checks the expected three-VPC topology,
  subnet and route-table separation, isolated private routes, explicit listener
  ingress, HTTPS-only egress, and absence of peering/transit connectivity.

### Terraform remote state

The state bucket is created by the separate `terraform/bootstrap-state/` stack with:

- Server-side encryption and versioning
- S3 public-access blocking
- A TLS-only bucket policy
- Native S3 state locking (`use_lockfile`)
- `prevent_destroy`, so teardown never removes it

### IAM

- EC2 instance roles grant CloudWatch log-delivery permissions for the configured log groups.
- When Systems Manager is enabled, the instance profile attaches `AmazonSSMManagedInstanceCore`.
- Instance and Flow Logs roles have customer-managed permissions boundaries limited to their log delivery and Systems Manager needs. The AWS Config role uses the AWS-managed `AWS_ConfigRole` policy as its boundary. The deployment policy requires those exact boundaries when creating or updating these roles.
- The optional VPC Flow Logs role is trust-restricted to this account and region; delivery permissions target the configured log groups, with `DescribeLogGroups` limited to its required account-level scope.
- The optional AWS Config recorder role trust is restricted to this account and region, and its S3 delivery permissions require the matching source account.
- The separate [`terraform/github-oidc/`](terraform/github-oidc/) root module provisions the GitHub Actions OIDC provider and three deployment roles through the reusable [`terraform/modules/iam/oidc-role/`](terraform/modules/iam/oidc-role/) module:
  - `honeypot-soc-dev-github-plan` trusts only the `terraform-plan` environment, with purpose-scoped AWS read access, state read access, and lock-file operations.
  - `honeypot-soc-dev-github-apply` trusts only the `terraform-apply` environment and receives create/update permissions for the lab resources.
  - `honeypot-soc-dev-github-destroy` trusts only the `terraform-destroy` environment and receives separate destroy permissions.
- Each deployment role has a customer-managed permissions boundary that caps its maximum permissions. The apply and destroy roles explicitly deny changes to all three GitHub deployment roles and the OIDC provider.
- To remain within AWS IAM quotas, the apply role separates infrastructure permissions into an inline role policy and IAM role-management permissions into a customer-managed policy; the destroy role uses an inline policy. Plan validation checks the 6,144-character managed-policy limit and the 10,240-character aggregate inline-policy limit per role.
- The apply role can pass only the instance, Config, and Flow Logs roles to their matching AWS services. It cannot change or remove their permissions boundaries, and it has no access to audit-bucket objects. The separate destroy role also explicitly denies deleting lab bucket objects; S3 audit data must be retained or removed through a separately authorized process.
- Plan, apply, and destroy OIDC subjects are separate exact environment claims. Required reviewers and branch restrictions must be configured on each GitHub environment.
- IAM Access Analyzer validates rendered IAM role trust policies and identity policies from both the deployment-role configuration and the infrastructure plan. A local policy guard also rejects broad wildcard write actions.
- The OIDC module deliberately uses local state and does not share the honeypot remote-state key.
- None of the deployment roles uses long-lived AWS access keys. Configure the repository variables `AWS_PLAN_ROLE_ARN`, `AWS_APPLY_ROLE_ARN`, and `AWS_DESTROY_ROLE_ARN` from the OIDC Terraform outputs. Human administrator and security-auditor roles are intentionally deferred; their MFA and identity-provider requirements remain outside this phase.

For module responsibilities, input/output contracts, provider ownership, and
state boundaries, see the [Terraform module guide](terraform/modules/README.md).

## CI/CD

Workflows authenticate to AWS with GitHub Actions OIDC (short-lived credentials,
no long-lived access keys).

| Workflow | Purpose |
|---|---|
| [`terraform-ci.yml`](.github/workflows/terraform-ci.yml) | Checkov Terraform scan, formatting, backend-free init, validation, plan/IAM guards, and telemetry-contract tests |
| [`terraform-plan-apply.yml`](.github/workflows/terraform-plan-apply.yml) | Validates rendered deployment IAM policies with IAM Access Analyzer, then creates a plan artifact for review; does not apply |
| [`terraform-apply.yml`](.github/workflows/terraform-apply.yml) | Applies the exact saved plan after confirmation and provenance checks |
| [`terraform-destroy.yml`](.github/workflows/terraform-destroy.yml) | Creates a separate destroy plan for review |
| [`terraform-destroy-apply.yml`](.github/workflows/terraform-destroy-apply.yml) | Applies the reviewed destroy plan after confirmation and provenance checks |

Apply and destroy-apply verify the source workflow run, commit, run attempt,
region, state backend, and SHA-256 digest of the downloaded saved plan before
assuming their respective OIDC roles. Configure required reviewers and branch
restrictions on the `terraform-plan`, `terraform-apply`, and
`terraform-destroy` GitHub environments; those protections are repository
settings and are not created by Terraform.

Normal apply plans are checked from Terraform's rendered plan JSON. The guard
blocks deletions/replacements and verifies the isolated network topology and
exposure rules, CloudTrail management-event coverage and file validation,
audit-bucket ownership, public-access blocking, versioning, encryption,
lifecycle retention, TLS-only policy and scoped service delivery, standard
CloudWatch log groups, encrypted EC2 root volumes and IMDSv2. When enabled in
the plan, it also checks VPC Flow Log coverage, required AWS Config rules, and
the Security Hub baseline subscription. Destruction uses its own plan/apply
flow.

The [`terraform-plan-apply.yml`](.github/workflows/terraform-plan-apply.yml)
workflow can print selected OIDC claims for troubleshooting before it assumes
the plan role. It decodes the claims locally in the runner and never prints the
JWT itself.

**Before using the workflows**, apply the separate OIDC Terraform root with
authorized AWS credentials, then configure the three repository role-ARN
variables, backend variables, GitHub environment reviewers, and branch
restrictions. Set the OIDC root's `aws_region` to the same region selected in
the plan/apply/destroy workflows; deployment permissions are region-restricted.
Human administrative access is not provisioned by this root.

## Cost management

**Defaults that limit spend:** honeypots off, GuardDuty, Security Hub, AWS Config,
and VPC Flow Logs off, no NAT Gateway or load balancer, and a 7-day CloudWatch
retention. The optional security services require an explicit variable or
workflow input to enable; no service is automatically enabled for convenience.

**What to keep in mind:**

- Budget alerts (USD 5 monthly threshold) do not cap spending or stop resources.
- Stopping an EC2 instance does not remove EBS storage, snapshots, S3 objects, CloudWatch Logs, or every public IPv4 charge.
- Estimate your region, run time, storage, traffic, logging, and optional services before deploying.
- **AWS Config:** charges can accrue from configuration items recorded and managed-rule evaluations/deliveries. The recorder uses `all_supported`, so cost depends on the number and change rate of supported resources.
- **GuardDuty:** usage-based charges depend on CloudTrail management-event volume, VPC Flow Logs and DNS data analyzed, and any enabled protection plans. Charges may continue even when the honeypot instances are stopped.
- **Security Hub:** current pay-as-you-go pricing depends on monitored resources and selected plans/add-ons. Some connected AWS services may be billed separately; check current regional pricing before enabling it.
- **VPC Flow Logs:** CloudWatch Logs ingestion, storage, and retention are chargeable; traffic volume drives ingestion.
- Check the current AWS regional pricing pages or AWS Pricing Calculator for account-specific estimates before enabling a service. The plan workflow defaults all four optional controls to off and requires an explicit reviewed plan to turn them on.
- Terraform plan output does not estimate charges. Before every potentially billable apply, review the resource plan, estimate costs for the expected runtime and usage, and obtain explicit operator approval. Do not infer Free Tier eligibility; it depends on account, offer terms, region, and current usage.
- Review the destroy plan before teardown, then check for residual billable resources. Stopping an instance is not equivalent to destroying storage, logs, audit objects, or public IPv4 resources.

## Known limitations

- This is a **single-account, us-east-1** foundation, not an AWS Organizations or Control Tower landing zone. It does not create multiple accounts, SCPs, a delegated security account, or cross-account log archive.
- No AWS-backed Terraform plan or fresh live telemetry test was run during the latest repository validation. Local AWS STS credentials were invalid; the runtime evidence below is historical, point-in-time evidence.
- The repo does not calculate AWS cost from Terraform plans. Estimates require current regional prices plus the actual enabled resources, runtime, log volume, traffic, and account eligibility.
- GitHub environment reviewers/branch restrictions, repository variables, AWS OIDC trust setup, and AWS account configuration must be configured and verified outside these workflow files.
- The nine Logs Insights queries are saved definitions for manual investigation, not scheduled detections. Windows event/query parsing requires validation against the target AMI's actual events.
- Honeypot listeners are intentionally public when configured, and outbound TCP 443 destinations are not restricted to AWS endpoints. This leaves exposure and egress-containment risks.
- The OIDC and bootstrap Terraform roots use separate local state. Protect and back up those state files; the lab S3 backend does not protect them.
- Audit S3 objects are intentionally protected from normal destroy permissions. Teardown can leave the audit bucket/data and therefore residual storage charges until retention expires or a separately authorized cleanup is performed.

## Definition of Done status

Repository implementation and static validation are not substitutes for live
AWS evidence. Status as of 2026-12-01:

| Requirement | Status and evidence |
|---|---|
| Landing-zone foundation | Terraform implementation is present; latest AWS deployment state was not verified. |
| Existing honeypot functionality | Historical Cowrie, web, Windows, and RDP-query evidence is documented; 29 offline tests pass; no fresh end-to-end telemetry retest was run. |
| Least-privilege IAM | Separate bounded plan/apply/destroy roles, instance roles, policy checks, and offline tests are present; live IAM Access Analyzer and deployed-role behavior remain unverified. |
| Network segmentation | Three isolated VPCs and tested plan guards are present; live deployed routes and security groups were not re-inspected. |
| Secured audit logging | Terraform config and static plan/security checks cover CloudTrail and S3 controls; current trail delivery and digest validation were not run. |
| Governance controls | Region, tagging, exposure, encryption, and optional-service controls are checked in code; AWS Config/GuardDuty/Security Hub behavior is unverified and those services remain opt-in. |
| Reusable Terraform modules | Local modules and their documented interfaces are present; offline Terraform validation passed for the main, bootstrap, and OIDC roots. |
| Secure CI/CD | OIDC workflows, separated roles, approval/provenance checks, and workflow contract tests are present; actual GitHub environment protections and OIDC execution have not been verified. |
| Automated security checks | Checkov 3.4.13 reported 305 passed, 0 failed, 52 skipped; 29 Python tests passed. |
| Detection revalidation | Nine query definitions and offline wiring tests are present; historical RDP query evidence exists, but no current live Logs Insights query run was performed. |
| Deployment and teardown documentation | Quick start, cost approval, OIDC setup, and separate destroy procedures are documented. |
| Deployment evidence for every claimed AWS integration | **Incomplete.** Existing evidence covers selected historical workload events; it does not prove every landing-zone integration or optional service in the current Terraform configuration. No AWS resources were deployed for this work. |

## Validation status

| Evidence available | Scope and remaining limitations |
|---|---|
| Repository validation on 2026-12-01: Terraform formatting; backend-free init/validate for the main root, bootstrap root, and GitHub OIDC root; 29 Python tests; Checkov 3.4.13 (305 passed, 0 failed, 52 skipped); workflow YAML parsing; `git diff --check` | Static validation only; no AWS-backed plan, deployment, cost estimate, or live telemetry test |
| Supplied EC2 screenshot shows three instances Running with 3/3 checks | Names are truncated; this is point-in-time EC2 status evidence |
| One Cowrie SSH test session appears in the CloudWatch event stream | Confirms the Linux event path for this session only; not continuous health or other source CIDRs |
| Interactive Cowrie test shows `whoami`, `uname -a`, `ls`, and `exit` | Does not establish production honeypot behavior or validate every attack scenario |
| One web POST appears in `/honeypot/dev/web/access` with the expected form fields, submission flag, and honeytoken | Confirms the event path for this request; the event contains field names, not submitted values |
| Three healthy Windows heartbeat events appear in `/honeypot/dev/health/windows`, two from the scheduled task | Confirms the health task ran unattended and heartbeat delivery for these samples; not continuous health |
| Windows Security and Sysmon events reached CloudWatch on the rebuilt Terraform-created instance; Sysmon Event IDs 1, 3, 11, and 22 were observed | Confirms delivery for the reported samples, including `write-health.ps1` process creation; not complete event coverage or saved-query results |
| TCP 3389 and TCP 445 both show `102.88.166.24/32` in the Windows security-group output | Confirms the allow-list at inspection time and why test attempts could reach the host; not successful RDP/SMB authentication or negative CIDR testing |
| The 4625 regex parsed `102.88.166.24` in three five-minute bins and reported `Showing 3 of 15 matched` | Confirms XML parsing and aggregation across 15 matched failed logons in 07:10, 07:20 and 07:30 UTC bins |
| The `windows-rdp-brute-force` threshold returned exactly two rows: 07:30 with 9 failures and 07:50 with 8 failures | Confirms real-event parsing, grouping and the `>= 5` threshold for source `102.88.166.24`; not an alert or an ongoing-detection test |
| An SSM account-lifecycle test created `honeytest`, added it to Administrators, removed it, and deleted it | Confirms all four `net` commands completed; Security Event IDs 4720, 4732, 4733, and 4726 should correspond to the lifecycle, but this is not a verified CloudWatch event record |
| Terraform formatting, validation, and local plan/IAM-guard tests cover the updated configuration | The reviewed-plan workflow's live IAM Access Analyzer check and AWS account behavior have not been run for this change; no AWS apply or mutation was performed |
| Repository contains nine saved Logs Insights query definitions | Query output has not been demonstrated by this evidence |
| Windows telemetry is configured in Terraform and bootstrap files | Windows query results, broader event-channel coverage, and XML parsing across the configured channels still require validation |
| Workflows contain OIDC and plan-provenance checks | External AWS IAM trust, GitHub environments, and account-specific cost/exposure are not verified here |

## Repository layout

```text
terraform/
  bootstrap-state/       # Separate S3 backend bucket bootstrap
  github-oidc/           # Separate local-state OIDC provider and plan/apply/destroy roles
  environments/dev/      # Development composition and example variables
  modules/
    README.md            # Module responsibilities, contracts, and state/provider boundaries
    networking/          # Isolated VPCs, routes, security groups
    iam/                 # EC2 profiles, log permissions, and reusable bounded OIDC roles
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

Terraform variables control honeypot exposure and optional services. Resources are
tagged with the project, environment, and security-telemetry classification.

## Skills demonstrated

- Designing isolated, intentionally exposed decoy environments in AWS
- Building reusable Terraform modules
- Applying IAM roles, instance profiles, and short-lived CI/CD authentication
- Centralizing host and application telemetry with bounded retention
- Turning investigation goals into version-controlled Logs Insights queries
- Protecting Terraform state and separating plan, apply, and teardown
- Weighing cost, operational risk, public exposure, and evidence requirements

## Author

**Oludemi Joshua**
Cybersecurity | Cloud Security | Blue Team | Security Automation

Building practical security solutions across cloud infrastructure, identity,
monitoring, and security engineering.
