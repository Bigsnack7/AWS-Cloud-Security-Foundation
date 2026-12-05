# AegisForge for AWS — Technical Guide

**SentinelForge implementation package · AWS cloud posture, detection, reporting, and guarded remediation**

> Start with the [one-minute project overview](README.md). This guide contains architecture, implementation boundaries, operating procedures, evidence labels, cost rules, and current validation status.

![Terraform](https://img.shields.io/badge/Terraform-1.10%2B-7B42BC?logo=terraform&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-us--east--1-FF9900?logo=amazonaws&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)
![Status](https://img.shields.io/badge/live%20AWS-not%20verified-orange)

> [!WARNING]
> AegisForge is not yet live-verified against a real account. Offline unit/mock
> tests prove implementation behavior, not AWS support or real-resource
> posture. No AWS resource was created or modified while evolving this repository.
> Do not interpret historical honeypot screenshots or redacted telemetry as live
> proof of the AegisForge scanner or remediator.

## Contents

- [Project identity](#project-identity)
- [Objective and scope](#objective-and-scope)
- [Architecture](#architecture)
- [Scanner design](#scanner-design)
- [Finding and severity model](#finding-and-severity-model)
- [Exceptions and accepted risk](#exceptions-and-accepted-risk)
- [Reporting and evidence](#reporting-and-evidence)
- [Remediation design](#remediation-design)
- [Live fixture method](#live-fixture-method)
- [OIDC and CI/CD](#oidc-and-cicd)
- [Shift-left pipeline](#shift-left-pipeline)
- [Cost and Free Tier rules](#cost-and-free-tier-rules)
- [Quick start](#quick-start)
- [Honeypot workload](#honeypot-workload)
- [Repository layout](#repository-layout)
- [Known limitations](#known-limitations)
- [Validation status](#validation-status)
- [Definition of Done status](#definition-of-done-status)
- [Progress and decisions](#progress-and-decisions)
- [Skills demonstrated](#skills-demonstrated)

## Project identity

**AegisForge for AWS** is the project and recruiter-facing platform name.

- `sentinelforge` is the current Python implementation package.
- `Terraform-Honeypot_Lab` is the existing repository and GitHub name.
- The existing Linux, web, and Windows honeypot Terraform remains the first audited workload.
- Renaming or moving the package or honeypot directories was deferred because it would create avoidable churn and is not a live-AWS requirement.

The name was selected to communicate:

- defense and posture management through “Aegis”;
- repeatable infrastructure and DevSecOps through “Forge”;
- AWS scope without claiming an official AWS product or certification.

## Objective and scope

The complete objective is to:

1. scan selected AWS services with a read-only boto3 client;
2. map findings to a transparent risk and gate policy;
3. emit JSON and JSONL evidence;
4. perform only explicitly allowlisted, reversible remediation;
5. preserve keyless GitHub Actions deployment and separate role boundaries;
6. maintain Terraform, Python, container-safe, and repository security gates;
7. produce live evidence in `docs/live-evidence/` once AWS approval and credentials are available.

Current implementation scope is intentionally bounded:

| Domain | Implemented checks |
|---|---|
| IAM | Password policy; active access keys unused for 90+ days; local customer-managed wildcard/admin policies; credential-report support |
| S3 | Account/bucket Public Access Block; bucket-policy public status; default encryption; versioning |
| EC2/EBS | Public security-group ingress; public 22/3389 exposure context; unencrypted volumes; regional EBS default encryption |
| CloudTrail | Missing/disabled trail; stopped logging; multi-region setting; log validation; KMS configuration |
| Infrastructure | Terraform fmt/validate, Checkov, TFLint, Trivy config scan, Gitleaks |

The platform does not claim complete AWS coverage, CIS certification, real-time
continuous monitoring, or proof that a workload is secure.

## Architecture

```mermaid
flowchart TB
  Operator["Operator / Security Reviewer"]
  Repo["GitHub Repository"]

  subgraph CI["GitHub Actions - Delivery Boundary"]
    direction LR
    Static["Shift-left Gates<br/>fmt · validate · Ruff · pytest"]
    ScanJob["Read-only Scan Workflow"]
    RemediateJob["terraform-remediate Workflow<br/>manual · main · reviewed"]
  end

  subgraph Trust["OIDC Trust Boundary"]
    direction LR
    GitHubOIDC["GitHub IAM OIDC Provider"]
    ScanRole["Scan Role<br/>read-only"]
    RemediateRole["Remediation Role<br/>single-action allowlist"]
  end

  subgraph Platform["AegisForge Platform"]
    direction TB

    subgraph Discovery["Discovery Plane - no mutation"]
      direction LR
      Session["Boto3 Default Chain"]
      Wrapper["Read-only Operation Wrapper<br/>Get · List · Describe"]
      Registry["Modular Check Registry"]
      Checks["IAM · S3 · EC2/EBS · CloudTrail"]
    end

    subgraph Decision["Policy and Evidence Plane"]
      direction LR
      Severity["Severity Policy"]
      Exceptions["Exception Policy<br/>expiry · owner · evidence"]
      Risk["Deduplication + Risk Engine"]
      CIS["CIS AWS Foundations Mapping"]
      Reports["JSON Report<br/>JSONL Audit"]
    end

    subgraph Change["Guarded Remediation Plane"]
      direction LR
      Validate["Exact Resource + Action Confirmation"]
      Rollback["Pre-change Rollback Capture"]
      Fix["One Reversible Fix"]
      Verify["Before / After Recheck"]
    end
  end

  subgraph AWS["AWS Account - us-east-1"]
    direction LR
    STS["STS Identity"]
    IAM["IAM"]
    S3["S3"]
    EC2["EC2 · EBS"]
    Trail["CloudTrail"]

    subgraph Workload["FIRST AUDITED WORKLOAD · Terraform Honeypot Lab"]
      direction LR
      CowrieSG["Cowrie security group<br/>TCP 22 accepted risk"]
      Cowrie["Linux EC2<br/>Cowrie SSH decoy"]
      WebSG["Web security group<br/>TCP 80 accepted risk"]
      Web["Linux EC2<br/>Flask web decoy"]
      WindowsSG["Windows security group<br/>TCP 3389 / optional 445 accepted risk"]
      Windows["Windows EC2<br/>RDP / optional SMB decoy"]
      CowrieSG -->|"attached to"| Cowrie
      WebSG -->|"attached to"| Web
      WindowsSG -->|"attached to"| Windows
    end
  end

  Operator -->|"review and dispatch"| Repo
  Repo --> Static
  Repo --> ScanJob
  Repo --> RemediateJob

  ScanJob -->|"id-token: write"| GitHubOIDC
  GitHubOIDC --> ScanRole
  ScanRole -->|"short-lived credentials"| Session

  Session --> Wrapper
  Wrapper --> Registry
  Registry --> Checks
  Checks --> STS
  Checks --> IAM
  Checks --> S3
  Checks --> EC2
  Checks --> CowrieSG
  Checks --> WebSG
  Checks --> WindowsSG
  Checks --> Trail

  Checks --> Risk
  Severity --> Risk
  Exceptions --> Risk
  Risk --> CIS
  CIS --> Reports

  Operator -->|"approve exact resource and action"| RemediateJob
  RemediateJob -->|"id-token: write"| GitHubOIDC
  GitHubOIDC --> RemediateRole
  RemediateRole --> Validate
  Validate --> Rollback
  Rollback --> Fix
  Fix --> Verify
  Verify --> S3
  Verify --> EC2
  Verify --> IAM
  Verify --> Trail
  Verify --> Reports

  Reports -->|"local or CI artifact"| Operator

  classDef boundary fill:#f8fafc,stroke:#64748b,stroke-width:2px,color:#0f172a
  classDef delivery fill:#eff6ff,stroke:#2563eb,stroke-width:2px,color:#172554
  classDef trust fill:#f5f3ff,stroke:#7c3aed,stroke-width:2px,color:#2e1065
  classDef discovery fill:#ecfdf5,stroke:#059669,stroke-width:2px,color:#064e3b
  classDef policy fill:#fefce8,stroke:#ca8a04,stroke-width:2px,color:#422006
  classDef change fill:#fff7ed,stroke:#ea580c,stroke-width:2px,color:#431407
  classDef aws fill:#f1f5f9,stroke:#475569,stroke-width:2px,color:#0f172a
  classDef workload fill:#fff1f2,stroke:#e11d48,stroke-width:2px,color:#881337

  class Operator,Repo boundary
  class Static,ScanJob,RemediateJob delivery
  class GitHubOIDC,ScanRole,RemediateRole trust
  class Session,Wrapper,Registry,Checks discovery
  class Severity,Exceptions,Risk,CIS,Reports policy
  class Validate,Rollback,Fix,Verify change
  class STS,IAM,S3,EC2,Trail aws
  class CowrieSG,Cowrie,WebSG,Web,WindowsSG,Windows workload

  style CI fill:#f8fafc,stroke:#94a3b8,stroke-width:1px
  style Trust fill:#faf5ff,stroke:#a78bfa,stroke-width:1px
  style Discovery fill:#f0fdf4,stroke:#86efac,stroke-width:1px
  style Decision fill:#fefce8,stroke:#fde047,stroke-width:1px
  style Change fill:#fffaf5,stroke:#fdba74,stroke-width:1px
  style AWS fill:#f8fafc,stroke:#64748b,stroke-width:2px
  style Workload fill:#fff1f2,stroke:#fecdd3,stroke-width:2px
```

The honeypot decoys are the first audited workload, not separate products or
scanner code. The scanner evaluates AWS posture (including their security
groups); it does not claim to inspect the decoy applications themselves.
Intentional listener exposure is recorded as accepted risk. This is the
Terraform-defined architecture and does not assert that the workload is
currently deployed.

### Design boundaries

- One service session is never promoted from read-only use to mutation.
- Scanner IAM permissions are separate from remediation IAM permissions.
- Remediation is never triggered by pull requests.
- All mutation actions require exact resource/action confirmation.
- Protected resources are denied rather than silently ignored.
- Findings stay in local files or CI artifacts, not CloudWatch.
- Account IDs are full in local reports and masked in published artifacts.

## Scanner design

The implementation uses a check registry. Each check is intended to expose:

- `check_id`;
- `service`;
- `required_permissions`;
- `run(context) -> list[Finding]`.

The implemented check groups are:

| Check ID | Required permissions or API family |
|---|---|
| `S3-POSTURE` | `s3:ListAllMyBuckets`, S3 control/bucket public-access and encryption/versioning/policy reads |
| `EC2-EBS-POSTURE` | `ec2:DescribeSecurityGroups`, `ec2:DescribeVolumes`, `ec2:GetEbsEncryptionByDefault` |
| `CLOUDTRAIL-POSTURE` | `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`, `cloudtrail:GetTrail` |
| `IAM-POSTURE` | password policy, user/key, credential-report, local-policy, and policy-version reads |

The scanner wrapper blocks AWS methods unless they begin with `Get*`, `List*`,
or `Describe*`. Paginators must represent an allowed read operation. The only
documented read wrapper exception is `GenerateCredentialReport`.

Every service-level API failure is represented as `ERROR` or `SKIPPED` in the
check results. It does not silently pass, and it does not stop unrelated checks
unless the CLI gate is configured to fail on permission/API errors.

## Finding and severity model

Every finding includes:

- finding ID
- check ID
- service
- resource ID
- title
- description
- severity
- evidence
- remediation
- scan timestamp
- account ID
- region
- status
- optional CIS mapping

Severity values are a single enum: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, and
`INFORMATIONAL`.

The single policy source is [`config/severity-policy.yaml`](config/severity-policy.yaml):

| Severity | Weight | Gate |
|---|---:|---|
| CRITICAL | 25 | FAIL |
| HIGH | 15 | FAIL |
| MEDIUM | 7 | WARN |
| LOW | 2 | Report only |
| INFORMATIONAL | 0 | Report only |

The score starts at 100 and subtracts weights for deduplicated findings:

```text
score = max(0, 100 - sum(weight per unique check_id/resource_id))
```

Deduplication prevents one root cause with repeated output from receiving
multiple independent scores. The score is a prioritization signal, not a
probability or certification.

CIS AWS Foundations mappings are in [`config/cis-mapping.yaml`](config/cis-mapping.yaml).
A mapping is only stated where it has a defensible control relationship. No
mapping is fabricated for a check that is outside a supported CIS control.

## Exceptions and accepted risk

[`config/exceptions.yaml`](config/exceptions.yaml) records accepted risk. An
entry requires:

- `id`
- `check_id`
- `resource_id`
- `owner`
- `reason`
- `created_date`
- `expires_at`
- `evidence_link`

Exceptions:

- expire no later than 90 days after creation;
- fail the gate when malformed or expired;
- appear as `ACCEPTED_EXCEPTION`, never as silent suppression;
- must name TCP 22/80/3389/445 intentional honeypot exposures separately;
- do not assert that an intentionally exposed workload is secure.

## Reporting and evidence

### JSON report

The local JSON report contains:

- schema version;
- tool;
- account, region, timing, scope, and read-only status;
- risk score and severity counts;
- service check results;
- exception violations;
- gate result;
- findings.

### JSONL audit report

The JSONL report contains a scan-summary record followed by one record per finding.

For published artifacts, account IDs are masked:

```text
123456789012 -> 1234****9012
```

The full account ID remains available in the local report for the operator.
Reports do not include credentials, secret values, or raw sensitive AWS API
responses.

## Remediation design

Implemented reversible actions:

| Finding | Apply action | Rollback |
|---|---|---|
| S3 Public Access Block off | Enable all four settings | Restore saved state or delete the saved block configuration |
| S3 versioning off | Enable | Suspend versioning and document that it cannot be fully removed |
| S3 default encryption | Set SSE-S3 or approved KMS configuration | Restore saved configuration |
| Public SSH/RDP SG rule | Revoke only the matching public 22/3389 rule | Re-authorize the saved rule |
| Weak IAM password policy | Apply `config/iam-password-policy.json` | Restore saved policy or delete if absent |
| Active unused access key | Deactivate | Reactivate |
| EBS default encryption off | Enable account-wide in `us-east-1` | Disable |
| Stopped CloudTrail logging | Start only an explicitly approved fixture trail | Stop the fixture trail |

Every apply requires:

1. `--apply`;
2. exact account confirmation;
3. exact resource confirmation;
4. exact action confirmation;
5. rollback file generation before mutation;
6. post-change matching-check verification;
7. JSONL actor/timestamp/old-state/new-state/result audit record.

Protected resources include:

- state bucket;
- audit bucket;
- CloudTrail trails outside an explicit fixture allowlist;
- OIDC roles and provider;
- any resource matching `exceptions.yaml`;
- Terraform or provider protected resources.

Buckets with a live website configuration require stronger dependency
confirmation. No bucket, volume, key, policy, instance, or trail is deleted.

No live fix should be claimed until the exact AWS API, before/after output,
rollback, and redacted audit evidence exist.

## Live fixture method

[`terraform/live-fixtures/`](terraform/live-fixtures/) contains opt-in Terraform
for separately approved proof fixtures:

- unattached TCP 22 security group open to `0.0.0.0/0`;
- unattached IAM policy with `Action: "*"`;
- empty S3 bucket with Public Access Block off and versioning suspended;
- optional weak account-wide password policy;
- optional IAM user and active access key.

The fixture root is not in the normal composition and is never applied by CI.
It is not a substitute for explicit approval.

Before fixture creation, the operator must approve the exact resource, AWS
charges, original account state, apply command, rollback command, and destroy
command. No NAT gateway, load balancer, RDS, extra EC2, or extra CloudTrail
trail is included.

For each live proof, save under `docs/live-evidence/`:

1. UTC command timestamp;
2. SentinelForge finding JSON;
3. matching raw AWS CLI `get/list/describe` output;
4. dry-run output;
5. rollback file;
6. apply output;
7. before/after output;
8. rollback output;
9. audit JSONL line.

Redact account IDs, account-bearing ARNs, access-key values, tokens, and
secrets. Save no raw credential report or secret-bearing API response.

## OIDC and CI/CD

Each OIDC role is separate:

| Role | Environment | Trust |
|---|---|---|
| Existing plan role | `terraform-plan` | Repository/environment exact subject |
| Existing apply role | `terraform-apply` | Repository/environment exact subject |
| Existing destroy role | `terraform-destroy` | Repository/environment exact subject |
| SentinelForge scan role | `sentinelforge-scan` | Repository/dedicated exact environment subject |
| SentinelForge remediator role | `terraform-remediate` | Repository/dedicated exact environment subject |

GitHub workflows use short-lived OIDC credentials, minimum `permissions:`,
commit-SHA action pins, and no `pull_request_target`.

Deployment and remediation workflows are dispatch/environment controlled.
Pull requests run static validation only; they never apply Terraform or invoke
the remediator.

## Shift-left pipeline

Current CI adds:

- Terraform fmt
- backend-free init/validate for main, bootstrap, OIDC, and fixture roots
- Checkov
- TFLint
- Trivy configuration scan
- Gitleaks
- Ruff
- pytest/unittest
- workflow contract tests

Dockerfile scanning is not applicable unless a Dockerfile is added. Trivy `fs`
scan scope is repository-based; a Dockerfile image scan is not run without a
Docker build artifact.

The historical repository reported 52 Checkov skips. These are not assumed
valid. Review and refresh the complete skip list with `docs/checkov-skip-review.md`.

## Cost and Free Tier rules

No AWS resources were created for repository implementation or live proof.
Expected implementation cost: **$0**.

- Do not assume Free Tier eligibility.
- EC2, EBS, public IPv4, CloudWatch, S3, CloudTrail data events, KMS,
  optional security services, and data transfer may incur charges.
- GuardDuty, Security Hub, AWS Config, and VPC Flow Logs stay off and are not
  scanner dependencies.
- NAT gateways, load balancers, RDS, extra EC2, and extra trails are not
  provisioned.
- Findings stay local or in CI artifacts.
- The existing USD 5 budget is not a spending cap.
- A separately approved USD 1 early-warning budget and forecasted-spend alert
  are recommended alongside the USD 5 budget.

Before AWS resource creation or mutation, state:

1. exact resource;
2. estimated account-specific cost impact;
3. dependencies;
4. apply command;
5. rollback command;
6. destroy command.

Then wait for explicit operator approval.

## Quick start

### Offline

```powershell
python -m pip install -e ".[dev]"
python -m pytest tests/test_phase1_baseline.py -v
python -m ruff check sentinelforge tests
python -m unittest discover -s tests -v
python -m unittest discover -s terraform/tests -v
terraform fmt -check -recursive
terraform -chdir=terraform/live-fixtures init -backend=false -input=false
terraform -chdir=terraform/live-fixtures validate -no-color
```

### Live scanner

Only after valid short-lived or OIDC credentials exist:

```powershell
aws sts get-caller-identity --region us-east-1 --output json
python -m sentinelforge scan `
  --region us-east-1 `
  --exceptions config/exceptions.yaml `
  --published
```

The live STS call must be redacted and saved if it is used as evidence.

## Honeypot workload

The existing decoys are the first audited workload:

| Decoy | Listener | Evidence scope |
|---|---|---|
| Cowrie/Linux | TCP 22 | Cowrie JSON, host and health telemetry |
| Flask/Linux | TCP 80 | Access JSON, honeytoken metadata |
| Windows | TCP 3389; optional 445 | Security, System, Sysmon, PowerShell |

Historical redacted evidence includes selected connection and telemetry samples.
Those samples confirm point-in-time event delivery only. They do not prove
ongoing health, complete event coverage, or live AegisForge posture.

## Repository layout

```text
sentinelforge/                 # scanner, policy, reporting, remediation
tests/                         # pytest/unittest product regressions
terraform/
  main.tf                      # existing deployment composition entry
  modules/                     # existing honeypot and security modules
  ssm/                         # Systems Manager command payloads and usage notes
  github-oidc/                 # existing and SentinelForge OIDC roles
  live-fixtures/               # opt-in approved live-test resources
config/
  severity-policy.yaml
  exceptions.yaml
  cis-mapping.yaml
  iam-password-policy.json
.github/workflows/             # CI, plan/apply/destroy, scan/remediate
docs/
  PROGRESS.md
  risk-methodology.md
  checkov-skip-review.md
  live-evidence/
detections/cloudwatch-logs-insights/
docs/deployment-evidence/
```

No honeypot directory move is recommended at this milestone. Keeping the
existing layout is the safer choice until the documented rewrite trade-offs are
reviewed and explicitly approved.

## Known limitations

- The live AWS STS and scanner identity are unverified.
- Live fixture, permission-failure, remediation, rollback, and residue tests are open.
- Historical evidence is point-in-time.
- The scanner does not cover every AWS service.
- The IAM unused-key check is heuristic and requires 90+ days; live `UseCase`
  dependencies must be reviewed before deactivation.
- CloudTrail KMS control review does not claim that SSE-S3 or no customer KMS
  key is necessarily insecure without account policy context.
- EBS default encryption does not retroactively encrypt existing volumes.
- S3 default encryption does not encrypt existing objects.
- S3 versioning cannot be fully removed after it is enabled.
- AWS role assumption, GitHub environment protections, and account-wide settings
  require external configuration.

## Validation status

### Evidence available

| Evidence | Status |
|---|---|
| 24 SentinelForge unit tests | Passed offline |
| 34 repository contract tests | Passed offline |
| Ruff | Passed offline |
| Terraform live-fixture validation | Passed offline |
| Terraform OIDC validation | Passed offline |
| Terraform formatting | Passed offline |
| Historical honeypot CloudWatch screenshots | Point-in-time evidence only |
| Live STS identity | Not tested — invalid local token |
| Live scanner | Not yet tested |
| Live permission-denial behavior | Not yet tested |
| Live fixture scan/fix/rollback | Not yet tested |
| Post-teardown residue check | Not yet tested |

### Feature evidence labels

Evidence labels in this guide use exactly:

- **Live-verified**
- **Unit-tested**
- **Mock-tested**
- **Not yet tested**

Current posture:

| Feature | Label | Limitation |
|---|---|---|
| Severity and gate policy | Unit-tested | Pure policy logic; no live AWS result |
| Finding schema and deduplication | Unit-tested | No live finding population |
| JSON/JSONL and masking | Unit-tested | No live published artifact verification |
| Read-only wrapper | Mock-tested | Mutation blocking tested offline; live role behavior open |
| Check registry | Unit-tested | Registration contract only |
| IAM/S3/EC2/CloudTrail checks | Mock-tested or Not yet tested | AWS APIs implemented; live correctness and permission failures remain open |
| S3 and general remediations | Mock-tested | No real-account apply/rollback proof |
| EBS default encryption | Not yet tested | Account-wide setting requires live explicit approval |
| CloudTrail logging | Not yet tested | Only an approved fixture trail may be live-tested |
| Live honeypot exceptions | Not yet tested | Exceptions are policy only until live detection is proven |

## Definition of Done status

The final Definition of Done is not yet met:

- [ ] Live STS identity
- [ ] Live permission-failure test
- [ ] Live true-positive fixture findings
- [ ] Live false-positive/known-good checks
- [ ] Live apply and rollback for each supported fix
- [ ] Live post-teardown residue check
- [ ] Redacted evidence saved under `docs/live-evidence/`
- [ ] Fresh Checkov skip review
- [ ] Workflows parse and execute in GitHub
- [ ] README and progress documentation synchronized

Offline implementation and test milestones are complete but do not substitute
for the live evidence gate.

## Progress and decisions

Current recorded progress is in [`docs/PROGRESS.md`](docs/PROGRESS.md).

Decisions:

- Keep the existing honeypot Terraform layout.
- Do not apply live fixtures without approval.
- Keep AegisForge brand separate from the `sentinelforge` implementation package.
- Keep findings and audit output out of CloudWatch.
- Keep GuardDuty, Security Hub, AWS Config, and VPC Flow Logs independent and off.
- Use dedicated scan/remediation OIDC trust and environments.

Open:

- live credentials;
- live AWS account and region;
- approved fixture scope;
- final Checkov skip refresh;
- live CI environment setup.

## Skills demonstrated

- AWS IAM and OIDC least privilege
- boto3 posture automation
- Terraform and infrastructure security
- DevSecOps shift-left CI/CD
- Security scoring and exception governance
- Reversible remediation and rollback evidence
- JSON/JSONL audit design
- Honest evidence labeling and known-limitations reporting

## Author

**Oludemi Joshua** · Cybersecurity · Cloud Security · Blue Team · Security Automation
