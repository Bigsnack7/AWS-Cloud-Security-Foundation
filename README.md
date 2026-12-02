<h1 align="center">AWS Cloud Security Foundation</h1>
<h3 align="center">Honeypot Lab V2: deception, telemetry, and detection on AWS, built entirely as code</h3>

<p align="center">
  <img alt="Terraform" src="https://img.shields.io/badge/Terraform-1.10%2B-7B42BC?logo=terraform&logoColor=white">
  <img alt="AWS" src="https://img.shields.io/badge/AWS-EC2%20%7C%20CloudWatch%20%7C%20CloudTrail-FF9900?logo=amazonaws&logoColor=white">
  <img alt="CI auth" src="https://img.shields.io/badge/CI%20auth-GitHub%20OIDC%20(no%20static%20keys)-0ea5e9">
  <img alt="Checkov" src="https://img.shields.io/badge/Checkov-305%20passed%20%7C%200%20failed-2ea44f">
  <img alt="Tests" src="https://img.shields.io/badge/tests-29%20passing-2ea44f">
</p>

<p align="center">
  <b>3</b> isolated decoys &nbsp;·&nbsp; <b>9</b> Logs Insights hunting queries &nbsp;·&nbsp; <b>3</b> scoped OIDC deploy roles &nbsp;·&nbsp; <b>0</b> long-lived AWS keys
</p>

---

## The idea

Attackers scan the internet constantly. This lab gives them something to find, **watches what they do**, and turns it into analyst-ready evidence. The whole stack is Terraform, and it deploys through a keyless GitHub Actions pipeline with a security guard on every plan.

It covers the loop a cloud security engineer owns: **build → expose deliberately → observe → detect → govern → tear down.**

```mermaid
%%{init: {"theme":"base","themeVariables":{"fontFamily":"ui-monospace, Menlo, Consolas, monospace","fontSize":"13px","lineColor":"#64748b"},"flowchart":{"curve":"basis","nodeSpacing":30,"rankSpacing":50}}}%%
flowchart LR
  NET(["🌐 Internet"]) -->|"CIDR allow-list"| D

  subgraph D["DECOYS · isolated VPCs"]
    direction TB
    L["🐧 Cowrie SSH :22"]
    W["🕸️ Flask web :80"]
    R["🪟 Windows RDP :3389"]
  end

  D -->|"CloudWatch Agent"| CW[("☁️ CloudWatch Logs")]
  CW --> Q["🔎 9 hunting queries"]
  CW --> A["🚨 Alarms"]
  CT["📜 CloudTrail"] --> S3[("🗄️ Audit bucket<br/>versioned · 90 days")]

  GH["🐙 GitHub Actions"] -->|"OIDC"| TF["🧱 Terraform<br/>plan · apply · destroy"]
  TF -. "provisions" .-> D

  classDef ext fill:#0f172a,stroke:#0f172a,color:#f8fafc
  classDef decoy fill:#fff7ed,stroke:#ea580c,color:#431407
  classDef data fill:#ecfeff,stroke:#0891b2,color:#083344
  classDef detect fill:#fefce8,stroke:#ca8a04,color:#422006
  classDef gov fill:#ecfdf5,stroke:#059669,color:#064e3b
  classDef ctrl fill:#f5f3ff,stroke:#7c3aed,color:#2e1065
  class NET ext
  class L,W,R decoy
  class CW data
  class Q,A detect
  class CT,S3 gov
  class GH,TF ctrl
  style D fill:#fffaf5,stroke:#fdba74,stroke-width:2px
```

> Full architecture diagram, design trade-offs, and setup are in the **[Technical Guide](README-DETAILS.md#architecture)**.

---

## What I built

| Area | Highlights |
|---|---|
| **Decoys** | Cowrie SSH, a Flask web decoy with honeytokens, and a Windows RDP host with Sysmon and PowerShell logging. All opt-in. |
| **Isolation** | One VPC per decoy. No peering, no NAT, no load balancer. Listener ingress exists only for explicit CIDRs. No public SSH/RDP admin rules; Systems Manager is the management path. |
| **Telemetry** | CloudWatch Logs for host and application events, health heartbeats, CloudTrail management events with log-file validation. |
| **Detection** | Nine version-controlled Logs Insights queries covering SSH, web, RDP, PowerShell, privilege escalation, log clearing, and admin activity. |
| **Governance** | Region lock, mandatory tags, encryption and TLS-only S3 policies, plus opt-in VPC Flow Logs, AWS Config rules, and Security Hub (FSBP). |
| **Pipeline** | Separate plan, apply, and destroy roles via GitHub OIDC. Permission-boundary capped, environment-gated, with provenance and SHA-256 plan checks before any apply. |

---

## Proof it works

Each decoy was attacked in a controlled test and the evidence is in the repo, redacted.

| Test | What was observed |
|---|---|
| 🐧 **Cowrie SSH** | Connection, login, commands, and session close reached CloudWatch |
| 🕸️ **Web form** | POST field names and the honeytoken were logged; password values were not |
| 🪟 **Windows** | Heartbeat, Security, and Sysmon (IDs 1, 3, 11, 22) delivered from a Terraform-built instance |
| 🔎 **RDP brute force** | Failed-logon Event 4625 records were parsed and grouped; the `>= 5` threshold returned bins of **9** and **8** failures |

**Validation highlights:**

- **Repository checks, 2026-12-01.** Terraform fmt and validate on all three roots, 29 local tests, Checkov 3.4.13 (305 passed, 0 failed, 52 skipped), and workflow YAML parsing all passed.
- **Scope.** These checks were offline, with no AWS-backed plan or fresh telemetry test. Runtime evidence is point-in-time, not proof of continuous health or complete Windows coverage. Queries are analyst-run, not scheduled alerts.

👉 [Evidence and validation limits](README-DETAILS.md#validation-status) · [Screenshots](docs/deployment-evidence)

---

## Skills this demonstrates

| Skill | Where to see it |
|---|---|
| Infrastructure as Code | [`terraform/modules/`](terraform/modules/README.md): reusable, bounded modules with documented contracts |
| IAM and least privilege | [Role table and permission boundaries](README-DETAILS.md#iam) |
| Secure CI/CD | [OIDC workflows and plan provenance](README-DETAILS.md#cicd) |
| Detection engineering | [`detections/`](detections/cloudwatch-logs-insights/README.md): nine queries, one validated on real events |
| Security-as-code | Checkov, plan-JSON guard, and IAM Access Analyzer in CI |
| Cloud governance | [Region, tag, encryption, and audit-log controls](README-DETAILS.md#security-design) |
| Cost and risk awareness | [Cost gate and teardown procedure](README-DETAILS.md#cost-management) |

---

## Stack

`AWS` · `Terraform` · `CloudWatch` · `CloudTrail` · `IAM OIDC` · `GitHub Actions` · `Checkov` · `Sysmon` · `Cowrie` · `Flask` · `Python`

---

## Explore

| | |
|---|---|
| 📘 [Technical Guide](README-DETAILS.md) | Architecture, setup, security design, costs, teardown |
| 🧱 [Terraform module guide](terraform/modules/README.md) | Module responsibilities and state boundaries |
| 🔎 [Detection query guide](detections/cloudwatch-logs-insights/README.md) | The nine queries and their limits |
| 🖼️ [Deployment evidence](docs/deployment-evidence) | Redacted screenshots from controlled tests |

---

## Honest status

This is a **single-account, `us-east-1` foundation**, not an AWS Organizations landing zone. The Terraform and repository checks are complete, but not every AWS integration has been freshly verified live, so the final Definition of Done is not yet met. The [validation matrix](README-DETAILS.md#validation-status) lists what is verified and what is not.

## Safety and cost

> [!WARNING]
> Honeypots are **intentionally exposed** and can incur AWS charges. Budget alerts do not cap spending, and Terraform plans are not cost estimates. Review the plan and CIDRs, estimate costs with the AWS Pricing Calculator, get explicit approval before applying, then tear down and check for residual resources. Details are in the [Technical Guide](README-DETAILS.md#quick-start).

---

## Author

**Oludemi Joshua**
Cybersecurity · Cloud Security · Blue Team · Security Automation

[LinkedIn](https://www.linkedin.com/in/your-handle) · [GitHub](https://github.com/Bigsnack7)
