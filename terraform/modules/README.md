# Terraform module guide

The development composition in [`../environments/dev/`](../environments/dev/)
connects the local modules below. The module sources are repository-local; they
are not published registry modules.

## Composition and state ownership

- [`../main.tf`](../main.tf) is the main Terraform root and passes configuration
  into the `dev` child module. The main root owns the remote lab state at
  `honeypot-soc/dev.tfstate`, with S3 native state locking enabled.
- `environments/dev` composes the workload modules and does **not** have its own
  state or provider configuration.
- [`../bootstrap-state/`](../bootstrap-state/) is a separate root that creates
  the protected S3 state bucket. Its local state must be secured separately.
- [`../github-oidc/`](../github-oidc/) is another separate root for the GitHub
  OIDC provider and its plan/apply/destroy roles. Its local state must also be
  secured separately.
- Provider configuration, version constraints, and default governance tags
  belong to the owning root. Do not add provider blocks to these child modules.

## Module responsibilities and interfaces

| Module | Responsibility | Main inputs | Outputs |
|---|---|---|---|
| [`networking/`](networking/) | Three isolated VPCs, public listener subnets, unrouted private subnets, routes, security groups, and optional VPC Flow Logs | `name_prefix`, `aws_region`, `vpc_cidr`, `availability_zone`, `honeypot_ingress_cidrs`, workload/listener enable flags, `log_retention_days` | `vpc_ids`, `subnet_ids`, `private_subnet_ids`, `security_group_ids`, `flow_log_group_names` |
| [`iam/`](iam/) | Honeypot instance role/profile and scoped CloudWatch/optional SSM access | `name_prefix`, `log_group_arns`, `enable_ssm_management` | `instance_profile_name` |
| [`iam/oidc-role/`](iam/oidc-role/) | Reusable bounded IAM role with exact GitHub environment subjects | `role_name`, `role_description`, `oidc_provider_arn`, `trusted_subjects`, boundary JSON, required governance `tags` | `role_arn`, `role_name`, `permissions_boundary_arn` |
| [`linux-honeypot/`](linux-honeypot/) | Optional Cowrie EC2 decoy and host/application telemetry bootstrap | Subnet, security group, instance profile, instance type, Cowrie version, and log-group names | `instance_id`, `public_ip` |
| [`web-honeypot/`](web-honeypot/) | Optional Flask web decoy and access/host telemetry bootstrap | Subnet, security group, instance profile, instance type, Flask version, and log-group names | `instance_id`, `public_ip` |
| [`windows-honeypot/`](windows-honeypot/) | Optional Windows decoy, pinned CloudWatch Agent, Security/Sysmon/PowerShell collection | Subnet, security group, instance profile, instance type, pinned agent version/digest, and log-group names | `instance_id`, `public_ip` |
| [`monitoring/`](monitoring/) | CloudWatch log groups and saved Logs Insights query definitions | `name_prefix`, `environment`, `aws_region`, `log_retention_days`, `query_definitions` | `log_group_names`, `log_group_arns` |
| [`security/`](security/) | CloudTrail and protected audit bucket, budget/alarms, and opt-in Config/GuardDuty/Security Hub | Region/prefix, optional-service flags, budget/alert settings, audit retention, health-log groups, instance IDs | `cloudtrail_bucket_name`, `alert_topic_arn` |

For complete variable types, validation rules, and descriptions, use each
module's `variables.tf` and `outputs.tf`. Root-level deployment settings live in
[`../variables.tf`](../variables.tf); environment defaults and resource
composition live in [`../environments/dev/`](../environments/dev/).

## Operating constraints

- Deploy only in **us-east-1**. The owning roots and workflows validate this
  region.
- Workloads are opt-in. Keep the three decoy enable flags false unless the
  reviewed plan, exposure, and account-specific cost estimate have been
  approved.
- Listener ingress is limited to explicit CIDRs. Do not use a broad CIDR unless
  Internet-wide exposure is deliberate and approved.
- VPC Flow Logs, AWS Config, GuardDuty, and Security Hub are optional and off by
  default; they can create usage-based charges. No module adds a NAT Gateway.
- Terraform plan output is not a cost estimate. Estimate expected charges for
  the selected resource set, runtime, storage, network traffic, and log volume
  before applying.
- Do not destroy the state bucket as part of lab teardown. Audit data is
  protected from ordinary destroy permissions and may require separate,
  authorized cleanup after the retention requirements are met.
