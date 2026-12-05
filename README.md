# AegisForge for AWS

**A Cloud Security Posture Management and DevSecOps platform for AWS — with the existing Linux, web, and Windows honeypots as the first audited workload.**

> **At a glance:** read-only AWS posture scanning · transparent risk scoring · JSON/JSONL evidence · severity gates · guarded reversible remediation · bounded Terraform delivery · explicit live-evidence labels.

![Status](https://img.shields.io/badge/status-offline%20validated%2C%20live%20AWS%20pending-orange)
![Terraform](https://img.shields.io/badge/Terraform-1.10%2B-7B42BC?logo=terraform&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-us--east--1-FF9900?logo=amazonaws&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)

## Why AegisForge

AegisForge separates posture discovery from change:

1. A read-only boto3 scanner detects configuration weaknesses.
2. A transparent policy engine scores and gates findings.
3. JSON and JSONL reports preserve account, resource, disposition, and scan evidence.
4. A separate, explicitly guarded remediator performs one reversible AWS action at a time.
5. Existing Terraform, OIDC, plan guards, and CloudWatch honeypot telemetry remain the audited implementation baseline.

The implementation package is currently named `sentinelforge`; moving or renaming the package is intentionally deferred to avoid unnecessary churn.

## Platform capabilities

| Area | Implemented scope |
|---|---|
| IAM | Password policy, active access keys unused for 90+ days, local wildcard/admin policies, and credential-report support |
| S3 | Public Access Block, bucket-policy public status, default encryption type, and versioning |
| EC2/EBS | Internet ingress, public SSH/RDP exposure, unencrypted volumes, and account EBS default encryption |
| CloudTrail | Missing/disabled trail, logging status, multi-region setting, log validation, and KMS configuration |
| Risk | CRITICAL/HIGH fail, MEDIUM warn, LOW/INFORMATIONAL report, with finding deduplication |
| Reporting | Full local JSON/JSONL reports and masked CI artifacts |
| Remediation | Dry-run-first reversible fixes with rollback capture, protected-resource deny-list, exact confirmations, and audit JSONL |
| IaC/CI | Checkov, TFLint, Trivy config scan, Gitleaks, Terraform fmt/validate, Ruff, pytest/unittest |

## Two-tool security boundary

| Component | Credentials | AWS mutation |
|---|---|---|
| Scanner | Dedicated read-only OIDC role or short-lived boto3-chain credentials | Never |
| Remediator | Separate `terraform-remediate` role | Only the explicitly named, reversible action |

The scanner is wrapped by an operation allowlist: only `Get*`, `List*`, `Describe*`, and paginators are permitted. `GenerateCredentialReport` is a separately documented read-only report-generation exception.

## The first audited workload

The three existing Terraform decoys remain the first posture-audit target:

- Cowrie SSH decoy on TCP 22
- Flask web decoy on TCP 80
- Windows RDP/optional SMB decoy on TCP 3389/445

Public honeypot listeners are intentionally reported by the scanner. `config/exceptions.yaml` records each accepted TCP 22/80/3389/445 exposure as an expiring, owned, evidence-linked accepted risk — never as a false claim that the workload is secure.

## Evidence policy

Every feature must use exactly one evidence label:

| Label | Meaning |
|---|---|
| **Live-verified** | Proven with real AWS API calls and redacted evidence |
| **Unit-tested** | Proven for pure logic only |
| **Mock-tested** | Offline regression only; not live-AWS proof |
| **Not yet tested** | No claim is made until live or unit evidence exists |

Live AWS evidence is currently absent. The existing credentials used in local validation produced `InvalidClientTokenId`, and no AWS resource was created or modified.

Mock/unit tests prove code paths and error handling only. They do not prove AWS support or live posture.

## Validation status

- 24 SentinelForge unit tests and 34 repository contract tests passed in the latest offline run.
- Ruff passed.
- Terraform formatting and live-fixture/OIDC validation passed.
- The opt-in live-fixture Terraform root was not applied.
- Live STS identity, permission-denial, fixture scan/remediation/rollback, post-teardown residue, and redacted AWS CLI evidence remain open.
- Gitleaks pre-commit environment setup remains incomplete locally; its CI action is configured.
- Checkov, TFLint, Trivy, and Gitleaks were not fully available in the local PATH and have not all been run locally.

See [the technical guide](README-DETAILS.md#validation-status) for the feature matrix and current limitations.

## Severity and exception policy

The single source of truth is [`config/severity-policy.yaml`](config/severity-policy.yaml):

- CRITICAL: fail
- HIGH: fail
- MEDIUM: warn
- LOW: report only
- INFORMATIONAL: report only

Exceptions live in [`config/exceptions.yaml`](config/exceptions.yaml). Each entry requires:

- check ID
- resource
- owner
- reason
- created date
- expiry no more than 90 days later
- evidence or design-document link

Malformed or expired exceptions fail the gate. Accepted exceptions appear explicitly in reports as accepted risk.

## Quick start

No AWS credentials are required for the offline suite.

```powershell
python -m pip install -e ".[dev]"
python -m pytest tests/test_phase1_baseline.py -v
python -m ruff check sentinelforge tests
python -m unittest discover -s tests -v
python -m unittest discover -s terraform/tests -v
terraform fmt -check -recursive
```

Use the Python 3.12 environment that provides boto3 and the pinned dev dependencies.

### Local CLI

The scanner requires short-lived MFA-protected or OIDC credentials obtained through boto3's default credential chain:

```powershell
python -m sentinelforge scan --region us-east-1 --exceptions config/exceptions.yaml --published
```

The remediator is dry-run by default:

```powershell
$env:SENTINELFORGE_REMEDIATION_BUCKETS = "approved-fixture-bucket"
python -m sentinelforge apply-action enable-s3-versioning `
  --resource approved-fixture-bucket `
  --expected-account 123456789012 `
  --confirm-account 123456789012 `
  --confirm-action ENABLE_S3_VERSIONING:approved-fixture-bucket
```

For live verification, use `--apply` only after exact resource/action approval. Rollback commands and pre-change rollback files are required; no live AWS mutation is performed by this repository in an offline run.

## Architecture

```mermaid
flowchart LR
  Operator["Operator / CI"]
  OIDC["GitHub OIDC"]
  ScannerRole["Read-only scan role"]
  RemediatorRole["Guarded remediator role"]
  Scanner["AegisForge scanner<br/>boto3 read wrapper"]
  Policy["Severity / exception / CIS policy"]
  Reports["JSON + JSONL reports"]
  Remediator["Per-finding reversible remediator"]
  Audit["Local or CI artifact audit"]

  subgraph AWS["AWS account / us-east-1"]
    Identity["STS / IAM"]
    PostureResources["S3 / EC2 / EBS / CloudTrail"]
    subgraph HoneypotLab["FIRST AUDITED WORKLOAD · Terraform Honeypot Lab"]
      direction LR
      CowrieSG["Cowrie security group<br/>TCP 22 accepted risk"]
      Cowrie["Linux EC2 · Cowrie SSH"]
      WebSG["Web security group<br/>TCP 80 accepted risk"]
      Web["Linux EC2 · Flask web decoy"]
      WindowsSG["Windows security group<br/>TCP 3389 / optional 445 accepted risk"]
      Windows["Windows EC2 · RDP / optional SMB"]
      CowrieSG -->|"attached to"| Cowrie
      WebSG -->|"attached to"| Web
      WindowsSG -->|"attached to"| Windows
    end
  end

  Operator --> OIDC
  OIDC --> ScannerRole
  OIDC --> RemediatorRole
  ScannerRole --> Scanner
  Scanner --> Identity
  Scanner -->|"read-only posture checks"| PostureResources
  Scanner -->|"checks exposure configuration"| CowrieSG
  Scanner -->|"checks exposure configuration"| WebSG
  Scanner -->|"checks exposure configuration"| WindowsSG
  Scanner --> Policy
  Policy --> Reports
  Reports --> Audit
  RemediatorRole --> Remediator
  Remediator --> PostureResources
  Remediator --> Audit
```

The scanner and remediator do not share write credentials. The honeypots are
the first audited workload; their intentional listener exposures are recorded
as accepted risks, not remediation targets. The diagram shows the
Terraform-defined architecture and does not assert that the workload is
currently deployed.

## Live fixture and teardown policy

The opt-in [`terraform/live-fixtures/`](terraform/live-fixtures/) root is designed for separately approved true-positive proof:

- unattached TCP 22 security group
- unattached wildcard IAM policy
- empty S3 fixture with Public Access Block and versioning off
- optional weak account password policy
- optional IAM user and access key

No live fixture may be created until the operator explicitly approves:

1. exact AWS resources;
2. account-specific cost impact;
3. Free Tier assumptions not made;
4. original password policy/key state;
5. apply and destroy commands;
6. residual-resource cleanup.

Destruction and residue verification are separate from implementation.

## Cost and Free Tier

No AWS resource was created for this repository evolution. The project expects **$0 implementation cost**.

- Never assume Free Tier eligibility; verify the account Billing console.
- No NAT gateway, load balancer, RDS, extra EC2, or extra CloudTrail trail is provisioned.
- GuardDuty, Security Hub, AWS Config, and VPC Flow Logs remain off and are not dependencies.
- Findings remain local or in CI artifacts, not CloudWatch.
- Budget alerts do not cap spending.
- Existing and recommended spend controls should include the USD 5 monthly budget plus a separately approved USD 1 early-warning budget and forecasted-spend alert.

Before any billable AWS action, report resource, cost, and destroy steps and wait for explicit approval.

## Repository layout

```text
sentinelforge/              # Scanner, policy, reports, remediator
tests/                      # Product pytest/unittest regression coverage
terraform/                  # Honeypot, OIDC, state, and live fixture roots
terraform/ssm/              # Systems Manager command payloads and usage notes
terraform/live-fixtures/    # Opt-in, never-applied insecure fixtures
config/                     # Severity, exceptions, CIS mapping, IAM policy
docs/                       # Progress, evidence, methodology, and Checkov review
.github/workflows/          # Pinned, minimal-permission CI and OIDC workflows
detections/                 # Existing CloudWatch Logs Insights detections
docs/deployment-evidence/   # Historical redacted honeypot evidence
```

## Repository safety

- Core honeypot code and Terraform module layout remain unchanged.
- Supporting SSM payloads are grouped under `terraform/ssm/`.
- GitHub Actions use commit-SHA action pins and OIDC, not long-lived AWS keys.
- No `pull_request_target` workflow or Terraform/remediation mutation in pull requests.
- Reports mask account IDs by default in published artifacts.
- Credentials and secrets are never accepted as CLI values or committed configuration.

## Recruiter and interview summary

AegisForge demonstrates:

- AWS identity and least-privilege engineering
- Modular boto3 security automation
- CIS control mapping and transparent risk scoring
- Shift-left Terraform and Python CI/CD
- Reversible remediation with protected-resource controls
- OIDC deployment boundaries and environment review gates
- Evidence discipline and honest live/offline status reporting

The repository should be described as a working implementation with offline proof and live-AWS verification pending — not as a fully live-verified production CSPM.

## Author

**Oludemi Joshua** · Cybersecurity · Cloud Security · Blue Team · Security Automation
