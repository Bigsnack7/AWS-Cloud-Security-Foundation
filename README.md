# Terraform Honeypot Lab V2 — Enterprise AWS Security Landing Zone

**A single-account AWS security landing-zone foundation extending the existing Linux, web, and Windows honeypot lab.**

> **At a glance:** Three isolated decoys · centralized CloudWatch telemetry · nine investigation queries · GitHub Actions with AWS OIDC.

> **Completion status:** Terraform implementation and repository checks are present, but the final Definition of Done is **not yet met**. The latest validation was offline; it did not verify every AWS integration or freshly retest live telemetry. See the [completion evidence matrix](README-DETAILS.md#definition-of-done-status).

## What I built

Terraform provisions three opt-in decoys:

- **Cowrie SSH**, a **Flask web decoy**, and a **Windows RDP decoy**.
- Separate VPCs, subnets, and security groups, with listener ingress opt-in and CIDR-restricted. No public SSH/RDP admin rules; Systems Manager is the intended management path.
- CloudWatch host/application telemetry, CloudTrail management events, and nine saved Logs Insights queries for analyst-led investigations.
- Optional security baseline: VPC Flow Logs, AWS Config managed checks, and Security Hub Foundational Security Best Practices.
- GitHub Actions deployment with short-lived AWS OIDC credentials and separate plan/apply/destroy roles.

## Validation highlights

Redacted evidence demonstrates these controlled test paths:

| Test | What the evidence demonstrates |
|---|---|
| Cowrie SSH | Connection, authentication, command, and session events reached CloudWatch |
| Web form | POST field names and a honeytoken were logged; password values were not |
| Windows | Heartbeat, Security, and Sysmon samples reached CloudWatch |
| RDP failure query | Event 4625 records were grouped; the `>= 5` threshold returned bins with 9 and 8 failures |

Evidence is point-in-time, not proof of continuous health or complete Windows coverage. Queries are analyst-run, not scheduled alerts. See [validation limits](README-DETAILS.md#validation-status).

**Repository checks (2026-12-01):** Terraform formatting and backend-free
validation passed for the main, bootstrap, and GitHub OIDC roots; all 29 local
tests passed; Checkov 3.4.13 reported 305 passed, 0 failed, and 52 skipped; and
workflow YAML parsing passed. These checks do not represent an AWS-backed plan
or a fresh telemetry test.

## Technology

`AWS` · `Terraform` · `CloudWatch` · `CloudTrail` · `IAM OIDC` · `GitHub Actions` · `Sysmon` · `Cowrie` · `Python`

## Explore

- [Technical guide: architecture, setup, security, and costs](README-DETAILS.md)
- [Terraform module guide](terraform/modules/README.md)
- [Detection query guide](detections/cloudwatch-logs-insights/README.md)
- [Redacted deployment evidence](docs/deployment-evidence/)

## Safety and cost

Honeypots are intentionally exposed and can incur AWS charges; Budget alerts do
not cap spending. Terraform plans are not cost estimates. Review the plan and
CIDRs, estimate account-specific costs with the AWS Pricing Calculator, and get
explicit approval before applying. Tear down test workloads and verify residual
resources. See the [technical guide](README-DETAILS.md) for deployment, cost,
security, evidence, and teardown details.

## Author

**Oludemi Joshua** · Cybersecurity · Cloud Security · Blue Team · Security Automation
