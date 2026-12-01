import argparse
import ipaddress
import json
import sys
from pathlib import Path


TAGGABLE_AWS_RESOURCE_TYPES = {
    "aws_budgets_budget",
    "aws_cloudtrail",
    "aws_cloudwatch_event_rule",
    "aws_cloudwatch_log_group",
    "aws_cloudwatch_metric_alarm",
    "aws_config_config_rule",
    "aws_default_security_group",
    "aws_flow_log",
    "aws_guardduty_detector",
    "aws_iam_instance_profile",
    "aws_iam_openid_connect_provider",
    "aws_iam_policy",
    "aws_iam_role",
    "aws_instance",
    "aws_internet_gateway",
    "aws_route_table",
    "aws_s3_bucket",
    "aws_security_group",
    "aws_sns_topic",
    "aws_subnet",
    "aws_vpc",
    "aws_vpc_security_group_egress_rule",
    "aws_vpc_security_group_ingress_rule",
}


def _planned_resources(module: dict) -> list[dict]:
    resources = list(module.get("resources", []))
    for child in module.get("child_modules", []):
        resources.extend(_planned_resources(child))
    return resources


def _resource(resources: list[dict], resource_type: str, name: str) -> dict | None:
    return next(
        (
            resource
            for resource in resources
            if resource.get("type") == resource_type and resource.get("name") == name
        ),
        None,
    )


def _network_violations(resources: list[dict]) -> list[str]:
    violations = []
    decoys = {"linux", "web", "windows"}
    required_resources = {
        ("aws_vpc", "honeypot"),
        ("aws_internet_gateway", "honeypot"),
        ("aws_subnet", "honeypot"),
        ("aws_subnet", "private"),
        ("aws_route_table", "public"),
        ("aws_route_table", "private"),
        ("aws_route_table_association", "public"),
        ("aws_route_table_association", "private"),
        ("aws_default_security_group", "deny_all"),
        ("aws_security_group", "honeypot"),
        ("aws_vpc_security_group_egress_rule", "https"),
    }

    def keyed_resources(resource_type: str, name: str) -> dict[str, dict]:
        matches = [
            resource
            for resource in resources
            if resource.get("type") == resource_type and resource.get("name") == name
        ]
        keyed = {
            str(resource.get("index")): resource
            for resource in matches
            if resource.get("index") is not None
        }
        if set(keyed) != decoys:
            violations.append(
                f"{resource_type}.{name} must have exactly one resource for each decoy VPC"
            )
        return keyed

    indexed_resources = {
        (resource_type, name): keyed_resources(resource_type, name)
        for resource_type, name in required_resources
    }

    for resource in resources:
        resource_type = resource.get("type", "")
        resource_name = resource.get("name", "")
        if (
            resource_type.startswith("aws_vpc_peering_connection")
            or resource_type.startswith("aws_ec2_transit_gateway_")
            or resource_type.startswith("aws_vpn_")
            or resource_type in {
                "aws_route",
                "aws_nat_gateway",
                "aws_egress_only_internet_gateway",
                "aws_internet_gateway_attachment",
                "aws_security_group_rule",
            }
        ):
            violations.append(f"{resource_type}.{resource_name} adds unapproved network connectivity")

    expected_type_counts = {
        "aws_vpc": 3,
        "aws_internet_gateway": 3,
        "aws_subnet": 6,
        "aws_route_table": 6,
        "aws_route_table_association": 6,
        "aws_default_security_group": 3,
        "aws_security_group": 3,
    }
    for resource_type, expected_count in expected_type_counts.items():
        actual_count = sum(resource.get("type") == resource_type for resource in resources)
        if actual_count != expected_count:
            violations.append(
                f"network plan must contain exactly {expected_count} {resource_type} resources"
            )

    for decoy in decoys:
        public_subnet = indexed_resources[("aws_subnet", "honeypot")].get(decoy)
        private_subnet = indexed_resources[("aws_subnet", "private")].get(decoy)
        if public_subnet is not None:
            values = public_subnet.get("values", {})
            if values.get("map_public_ip_on_launch") is not False:
                violations.append(f"public honeypot subnet {decoy} must not auto-assign public IPs")
            if values.get("tags", {}).get("Exposure") != "Public-Honeypot-Only":
                violations.append(f"public honeypot subnet {decoy} must be tagged as honeypot-only")
        if private_subnet is not None:
            values = private_subnet.get("values", {})
            if values.get("map_public_ip_on_launch") is not False:
                violations.append(f"private subnet {decoy} must not auto-assign public IPs")
            if values.get("tags", {}).get("Exposure") != "Private-Isolated-No-Internet":
                violations.append(f"private subnet {decoy} must be tagged as isolated")

    public_tables = [
        resource for resource in resources
        if resource.get("type") == "aws_route_table" and resource.get("name") == "public"
    ]
    for table in public_tables:
        values = table.get("values", {})
        routes = values.get("route", [])
        if len(routes) != 1 or routes[0].get("cidr_block") != "0.0.0.0/0":
            violations.append("each public route table must contain only its default IPv4 route")
        elif any(
            routes[0].get(attribute)
            for attribute in (
                "nat_gateway_id",
                "vpc_peering_connection_id",
                "transit_gateway_id",
                "network_interface_id",
            )
        ):
            violations.append("public default routes must not use NAT, peering, transit, or ENI targets")
        if values.get("tags", {}).get("Exposure") != "Public-Internet-Gateway":
            violations.append("public route tables must be tagged as internet-gateway routes")

    private_tables = [
        resource for resource in resources
        if resource.get("type") == "aws_route_table" and resource.get("name") == "private"
    ]
    for table in private_tables:
        values = table.get("values", {})
        if values.get("route", []):
            violations.append("private route tables must have no configured routes")
        if values.get("tags", {}).get("Exposure") != "Private-No-Default-Route":
            violations.append("private route tables must be tagged as having no default route")

    security_groups = [
        resource for resource in resources if resource.get("type") == "aws_security_group"
    ]
    if len(security_groups) != 3 or any(
        resource.get("name") != "honeypot" for resource in security_groups
    ):
        violations.append("only the three isolated honeypot security groups are permitted")
    for group in security_groups:
        values = group.get("values", {})
        if values.get("ingress") != []:
            violations.append("honeypot security groups must not define inline ingress rules")
        if values.get("egress") != []:
            violations.append("honeypot security groups must not define inline egress rules")

    default_security_groups = [
        resource
        for resource in resources
        if resource.get("type") == "aws_default_security_group"
    ]
    for group in default_security_groups:
        values = group.get("values", {})
        if values.get("ingress") != [] or values.get("egress") != []:
            violations.append("each VPC default security group must deny all ingress and egress")

    ingress_rules = [
        resource for resource in resources
        if resource.get("type") in {
            "aws_vpc_security_group_ingress_rule",
            "aws_security_group_rule",
        }
    ]
    listener_ports = {"linux": {22}, "web": {80}, "windows": {3389, 445}}
    if any(resource.get("name") != "honeypot_listener" for resource in ingress_rules):
        violations.append("only explicit honeypot listener ingress rules are permitted")
    for rule in ingress_rules:
        values = rule.get("values", {})
        index = str(rule.get("index", ""))
        decoy = index.split("-", 1)[0]
        source = values.get("cidr_ipv4")
        try:
            network = ipaddress.ip_network(source, strict=True)
            valid_ipv4_source = isinstance(network, ipaddress.IPv4Network)
        except (TypeError, ValueError):
            valid_ipv4_source = False
        if not valid_ipv4_source or any(
            values.get(attribute)
            for attribute in ("cidr_ipv6", "prefix_list_id", "referenced_security_group_id")
        ):
            violations.append("honeypot listener rules must use an explicit canonical IPv4 CIDR")
        port = values.get("from_port")
        if (
            values.get("ip_protocol") != "tcp"
            or port != values.get("to_port")
            or port not in {22, 80, 3389, 445}
            or port not in listener_ports.get(decoy, set())
        ):
            violations.append("honeypot ingress must match its decoy's TCP listener ports")

    egress_rules = [
        resource for resource in resources
        if resource.get("type") in {
            "aws_vpc_security_group_egress_rule",
            "aws_security_group_rule",
        }
    ]
    if len(egress_rules) != 3 or any(resource.get("name") != "https" for resource in egress_rules):
        violations.append("each honeypot security group must have only its HTTPS egress rule")
    for rule in egress_rules:
        values = rule.get("values", {})
        if (
            values.get("ip_protocol") != "tcp"
            or values.get("from_port") != 443
            or values.get("to_port") != 443
            or values.get("cidr_ipv4") != "0.0.0.0/0"
            or values.get("cidr_ipv6") is not None
        ):
            violations.append("honeypot egress must be limited to TCP 443 over IPv4")

    return violations


def _security_violations(plan: dict) -> list[str]:
    root_module = plan.get("planned_values", {}).get("root_module", {})
    resources = _planned_resources(root_module)
    violations = _network_violations(resources)
    variables = plan.get("variables", {})
    supported_log_retention_days = {
        1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365,
        400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653,
    }
    if variables.get("aws_region", {}).get("value") != "us-east-1":
        violations.append("deployment region must be the approved us-east-1 region")

    required_tags = {
        "Project": "Honeypot-SOC-Lab",
        "Environment": variables.get("environment", {}).get("value"),
        "ManagedBy": "Terraform",
        "DataClassification": "SecurityTelemetry",
    }
    if not required_tags["Environment"]:
        violations.append("deployment environment must be set for mandatory resource tags")
    for resource in resources:
        resource_type = resource.get("type", "")
        if resource.get("mode", "managed") != "managed":
            continue
        values = resource.get("values", {})
        if resource_type not in TAGGABLE_AWS_RESOURCE_TYPES and "tags_all" not in values and "tags" not in values:
            continue
        tags = values.get("tags_all")
        if not isinstance(tags, dict):
            tags = values.get("tags")
        if not isinstance(tags, dict):
            violations.append(f"{resource_type}.{resource.get('name', '<unknown>')} must have governance tags")
            continue
        missing_tags = [
            key
            for key, expected_value in required_tags.items()
            if not expected_value or tags.get(key) != expected_value
        ]
        if missing_tags:
            violations.append(
                f"{resource_type}.{resource.get('name', '<unknown>')} is missing required tags or has incorrect values: "
                + ", ".join(missing_tags)
            )

    def require_resource(resource_type: str, name: str) -> dict | None:
        resource = _resource(resources, resource_type, name)
        if resource is None:
            violations.append(f"required resource is missing: {resource_type}.{name}")
            return None
        return resource.get("values", {})

    trail = require_resource("aws_cloudtrail", "management")
    if trail is not None:
        for attribute in (
            "include_global_service_events",
            "is_multi_region_trail",
            "enable_log_file_validation",
            "enable_logging",
        ):
            if trail.get(attribute) is not True:
                violations.append(f"aws_cloudtrail.management must set {attribute}=true")
        management_selectors = [
            selector for selector in trail.get("event_selector", [])
            if selector.get("include_management_events") is True
            and selector.get("read_write_type") == "All"
        ]
        if not management_selectors:
            violations.append("aws_cloudtrail.management must capture all management events")
        if trail.get("s3_key_prefix") != "cloudtrail":
            violations.append("aws_cloudtrail.management must use the dedicated cloudtrail prefix")

    audit_bucket = require_resource("aws_s3_bucket", "audit")
    if audit_bucket is not None and audit_bucket.get("force_destroy") is not False:
        violations.append("aws_s3_bucket.audit must not force-delete audit records")

    ownership = require_resource("aws_s3_bucket_ownership_controls", "audit")
    ownership_rules = ownership.get("rule", []) if ownership is not None else []
    if not ownership_rules or ownership_rules[0].get("object_ownership") != "BucketOwnerEnforced":
        violations.append("aws_s3_bucket_ownership_controls.audit must enforce bucket ownership")

    public_access = require_resource("aws_s3_bucket_public_access_block", "audit")
    if public_access is not None:
        for attribute in (
            "block_public_acls",
            "block_public_policy",
            "ignore_public_acls",
            "restrict_public_buckets",
        ):
            if public_access.get(attribute) is not True:
                violations.append(f"aws_s3_bucket_public_access_block.audit must set {attribute}=true")

    versioning = require_resource("aws_s3_bucket_versioning", "audit")
    if versioning is not None:
        configurations = versioning.get("versioning_configuration", [])
        if not configurations or configurations[0].get("status") != "Enabled":
            violations.append("aws_s3_bucket_versioning.audit must be Enabled")

    encryption = require_resource("aws_s3_bucket_server_side_encryption_configuration", "audit")
    if encryption is not None:
        rules = encryption.get("rule", [])
        encryption_settings = rules[0].get("apply_server_side_encryption_by_default", []) if rules else []
        if not encryption_settings or encryption_settings[0].get("sse_algorithm") not in ("AES256", "aws:kms"):
            violations.append("aws_s3_bucket_server_side_encryption_configuration.audit must use server-side encryption")

    lifecycle = require_resource("aws_s3_bucket_lifecycle_configuration", "audit")
    lifecycle_rules = lifecycle.get("rule", []) if lifecycle is not None else []
    audit_retention_days = variables.get("audit_log_retention_days", {}).get("value")
    configured_retention = False
    for rule in lifecycle_rules:
        expiration = rule.get("expiration", [])
        noncurrent_expiration = rule.get("noncurrent_version_expiration", [])
        if (
            rule.get("status") == "Enabled"
            and expiration
            and expiration[0].get("days") == audit_retention_days
            and noncurrent_expiration
            and noncurrent_expiration[0].get("noncurrent_days") == audit_retention_days
        ):
            configured_retention = True
    if not configured_retention:
        violations.append("audit bucket lifecycle must expire current and noncurrent versions at the configured retention")

    bucket_policy = require_resource("aws_s3_bucket_policy", "audit")
    if bucket_policy is not None:
        try:
            policy = json.loads(bucket_policy.get("policy", ""))
        except (TypeError, json.JSONDecodeError):
            policy = {}
        transport_denied = any(
            statement.get("Effect") == "Deny"
            and "s3:*" in (
                statement.get("Action", [])
                if isinstance(statement.get("Action", []), list)
                else [statement.get("Action")]
            )
            and statement.get("Condition", {}).get("Bool", {}).get("aws:SecureTransport") == "false"
            for statement in policy.get("Statement", [])
        )
        if not transport_denied:
            violations.append("aws_s3_bucket_policy.audit must deny insecure transport")

        statements = policy.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]

        def statement_grants_cloudtrail(sid: str, action: str, required_resource: str) -> bool:
            for statement in statements:
                if statement.get("Sid") != sid or statement.get("Effect") != "Allow":
                    continue
                actions = statement.get("Action", [])
                actions = actions if isinstance(actions, list) else [actions]
                principal = statement.get("Principal", {})
                service = principal.get("Service") if isinstance(principal, dict) else None
                condition = statement.get("Condition", {})
                source_account = condition.get("StringEquals", {}).get("aws:SourceAccount")
                source_arn = condition.get("ArnEquals", {}).get("aws:SourceArn")
                resources = statement.get("Resource", [])
                resources = resources if isinstance(resources, list) else [resources]
                trail_name = trail.get("name") if trail is not None else None
                expected_trail_suffix = f":trail/{trail_name}" if trail_name else ""
                source_arn_parts = source_arn.split(":") if isinstance(source_arn, str) else []
                if (
                    action in actions
                    and service == "cloudtrail.amazonaws.com"
                    and isinstance(source_account, str)
                    and source_account.isdigit()
                    and len(source_account) == 12
                    and len(source_arn_parts) >= 6
                    and source_arn_parts[2] == "cloudtrail"
                    and source_arn_parts[4] == source_account
                    and expected_trail_suffix
                    and source_arn.endswith(expected_trail_suffix)
                    and any(required_resource in resource for resource in resources)
                ):
                    return True
            return False

        if not statement_grants_cloudtrail("CloudTrailBucketAclCheck", "s3:GetBucketAcl", ":s3:::"):
            violations.append("audit bucket policy must scope CloudTrail ACL checks to the account and trail")
        if not statement_grants_cloudtrail("CloudTrailWrite", "s3:PutObject", "/cloudtrail/AWSLogs/"):
            violations.append("audit bucket policy must scope CloudTrail writes to the account and trail prefix")

        cloudtrail_write = next(
            (statement for statement in statements if statement.get("Sid") == "CloudTrailWrite"),
            {},
        )
        acl_values = cloudtrail_write.get("Condition", {}).get("StringEquals", {}).get("s3:x-amz-acl")
        if acl_values != "bucket-owner-full-control":
            violations.append("CloudTrail writes must require bucket-owner-full-control")

    log_groups = [resource for resource in resources if resource.get("type") == "aws_cloudwatch_log_group"]
    if not log_groups:
        violations.append("at least one retained CloudWatch log group must be configured")
    for group in log_groups:
        values = group.get("values", {})
        name = group.get("name", "<unknown>")
        if values.get("log_group_class") != "STANDARD":
            violations.append(f"aws_cloudwatch_log_group.{name} must use the STANDARD class")
        if values.get("retention_in_days") not in supported_log_retention_days:
            violations.append(f"aws_cloudwatch_log_group.{name} must have supported finite retention")
        tags = values.get("tags", {})
        if not tags.get("Name") or not tags.get("LogClass"):
            violations.append(f"aws_cloudwatch_log_group.{name} must have Name and LogClass tags")

    instances = [resource for resource in resources if resource.get("type") == "aws_instance"]
    for instance in instances:
        values = instance.get("values", {})
        name = instance.get("name", "<unknown>")
        metadata_options = values.get("metadata_options", [])
        if not metadata_options or metadata_options[0].get("http_tokens") != "required":
            violations.append(f"aws_instance.{name} must require IMDSv2 tokens")
        root_volumes = values.get("root_block_device", [])
        if not root_volumes or root_volumes[0].get("encrypted") is not True:
            violations.append(f"aws_instance.{name} must encrypt its root volume")

    flow_logs_enabled = variables.get("enable_vpc_flow_logs", {}).get("value") is True
    config_enabled = variables.get("enable_aws_config", {}).get("value") is True
    security_hub_enabled = variables.get("enable_security_hub", {}).get("value") is True

    if flow_logs_enabled:
        vpc_count = sum(resource.get("type") == "aws_vpc" for resource in resources)
        flow_log_count = sum(resource.get("type") == "aws_flow_log" for resource in resources)
        if vpc_count == 0 or flow_log_count != vpc_count:
            violations.append("VPC Flow Logs must be configured for every honeypot VPC")

    if config_enabled:
        config_rules = [
            resource.get("values", {}).get("source", [{}])[0].get("source_identifier")
            for resource in resources
            if resource.get("type") == "aws_config_config_rule"
        ]
        required_rules = {
            "CLOUD_TRAIL_ENABLED",
            "CLOUD_TRAIL_LOG_FILE_VALIDATION_ENABLED",
            "S3_BUCKET_PUBLIC_READ_PROHIBITED",
            "S3_BUCKET_PUBLIC_WRITE_PROHIBITED",
            "ROOT_ACCOUNT_MFA_ENABLED",
            "IAM_USER_MFA_ENABLED",
            "ENCRYPTED_VOLUMES",
        }
        if flow_logs_enabled:
            required_rules.add("VPC_FLOW_LOGS_ENABLED")
        missing_rules = required_rules.difference(config_rules)
        if missing_rules:
            violations.append(f"AWS Config baseline is missing rules: {', '.join(sorted(missing_rules))}")

    if security_hub_enabled:
        standard = _resource(resources, "aws_securityhub_standards_subscription", "foundational")
        standard_arn = standard.get("values", {}).get("standards_arn") if standard else None
        expected_suffix = ":standards/aws-foundational-security-best-practices/v/1.0.0"
        if not isinstance(standard_arn, str) or not standard_arn.endswith(expected_suffix):
            violations.append("Security Hub must subscribe to AWS Foundational Security Best Practices v1.0.0")

    return violations


def main() -> int:
    parser = argparse.ArgumentParser(description="Reject destructive actions in a normal Terraform apply plan.")
    parser.add_argument("plan_json", type=Path)
    args = parser.parse_args()

    plan = json.loads(args.plan_json.read_text(encoding="utf-8"))
    destructive = []
    for resource in plan.get("resource_changes", []):
        actions = resource.get("change", {}).get("actions", [])
        if "delete" in actions:
            destructive.append(f"{resource.get('address', '<unknown>')}: {','.join(actions)}")

    security_violations = _security_violations(plan)
    if destructive or security_violations:
        print("Normal apply blocked by plan safety/security validation:", file=sys.stderr)
    if destructive:
        print("Destructive changes:", file=sys.stderr)
        for item in destructive:
            print(f"  {item}", file=sys.stderr)
    if security_violations:
        print("Security control violations:", file=sys.stderr)
        for item in security_violations:
            print(f"  {item}", file=sys.stderr)
    if destructive:
        print("Review and resolve destructive changes, or use the separately protected destroy workflow.", file=sys.stderr)
    if destructive or security_violations:
        return 1

    print("Plan guard passed: no deletes/replacements and required security controls are satisfied.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
