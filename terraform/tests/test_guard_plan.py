import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).parents[1] / "scripts" / "guard-plan.py"


class PlanGuardTests(unittest.TestCase):
    def governance_tags(self, additional=None):
        tags = {
            "Project": "Honeypot-SOC-Lab",
            "Environment": "dev",
            "ManagedBy": "Terraform",
            "DataClassification": "SecurityTelemetry",
        }
        if additional:
            tags.update(additional)
        return tags

    def network_resources(self):
        resources = []
        for decoy in ("linux", "web", "windows"):
            resources.extend(
                [
                    {
                        "type": "aws_vpc",
                        "name": "honeypot",
                        "index": decoy,
                        "values": {"tags_all": self.governance_tags()},
                    },
                    {
                        "type": "aws_internet_gateway",
                        "name": "honeypot",
                        "index": decoy,
                        "values": {"tags_all": self.governance_tags()},
                    },
                    {
                        "type": "aws_subnet",
                        "name": "honeypot",
                        "index": decoy,
                        "values": {
                            "map_public_ip_on_launch": False,
                            "tags": {"Exposure": "Public-Honeypot-Only"},
                            "tags_all": self.governance_tags(
                                {"Exposure": "Public-Honeypot-Only"}
                            ),
                        },
                    },
                    {
                        "type": "aws_subnet",
                        "name": "private",
                        "index": decoy,
                        "values": {
                            "map_public_ip_on_launch": False,
                            "tags": {"Exposure": "Private-Isolated-No-Internet"},
                            "tags_all": self.governance_tags(
                                {"Exposure": "Private-Isolated-No-Internet"}
                            ),
                        },
                    },
                    {
                        "type": "aws_route_table",
                        "name": "public",
                        "index": decoy,
                        "values": {
                            "route": [{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-example"}],
                            "tags": {"Exposure": "Public-Internet-Gateway"},
                            "tags_all": self.governance_tags(
                                {"Exposure": "Public-Internet-Gateway"}
                            ),
                        },
                    },
                    {
                        "type": "aws_route_table",
                        "name": "private",
                        "index": decoy,
                        "values": {
                            "route": [],
                            "tags": {"Exposure": "Private-No-Default-Route"},
                            "tags_all": self.governance_tags(
                                {"Exposure": "Private-No-Default-Route"}
                            ),
                        },
                    },
                    {
                        "type": "aws_route_table_association",
                        "name": "public",
                        "index": decoy,
                        "values": {},
                    },
                    {
                        "type": "aws_route_table_association",
                        "name": "private",
                        "index": decoy,
                        "values": {},
                    },
                    {
                        "type": "aws_default_security_group",
                        "name": "deny_all",
                        "index": decoy,
                        "values": {
                            "ingress": [],
                            "egress": [],
                            "tags_all": self.governance_tags(),
                        },
                    },
                    {
                        "type": "aws_security_group",
                        "name": "honeypot",
                        "index": decoy,
                        "values": {
                            "ingress": [],
                            "egress": [],
                            "tags_all": self.governance_tags(),
                        },
                    },
                    {
                        "type": "aws_vpc_security_group_egress_rule",
                        "name": "https",
                        "index": decoy,
                        "values": {
                            "ip_protocol": "tcp",
                            "from_port": 443,
                            "to_port": 443,
                            "cidr_ipv4": "0.0.0.0/0",
                            "tags_all": self.governance_tags(),
                        },
                    },
                ]
            )
        return resources

    def secure_plan(self, resource_changes):
        resources = self.network_resources() + [
            {
                "type": "aws_cloudtrail",
                "name": "management",
                "values": {
                    "name": "honeypot-soc-dev-management-trail",
                    "include_global_service_events": True,
                    "is_multi_region_trail": True,
                    "enable_log_file_validation": True,
                    "enable_logging": True,
                    "s3_key_prefix": "cloudtrail",
                    "event_selector": [
                        {
                            "include_management_events": True,
                            "read_write_type": "All",
                        }
                    ],
                    "tags_all": self.governance_tags(),
                },
            },
            {
                "type": "aws_s3_bucket",
                "name": "audit",
                "values": {
                    "force_destroy": False,
                    "tags_all": self.governance_tags(),
                },
            },
            {
                "type": "aws_s3_bucket_ownership_controls",
                "name": "audit",
                "values": {
                    "rule": [{"object_ownership": "BucketOwnerEnforced"}],
                },
            },
            {
                "type": "aws_s3_bucket_public_access_block",
                "name": "audit",
                "values": {
                    "block_public_acls": True,
                    "block_public_policy": True,
                    "ignore_public_acls": True,
                    "restrict_public_buckets": True,
                },
            },
            {
                "type": "aws_s3_bucket_versioning",
                "name": "audit",
                "values": {"versioning_configuration": [{"status": "Enabled"}]},
            },
            {
                "type": "aws_s3_bucket_lifecycle_configuration",
                "name": "audit",
                "values": {
                    "rule": [
                        {
                            "status": "Enabled",
                            "expiration": [{"days": 90}],
                            "noncurrent_version_expiration": [{"noncurrent_days": 90}],
                        }
                    ]
                },
            },
            {
                "type": "aws_s3_bucket_server_side_encryption_configuration",
                "name": "audit",
                "values": {
                    "rule": [
                        {
                            "apply_server_side_encryption_by_default": [
                                {"sse_algorithm": "AES256"}
                            ]
                        }
                    ]
                },
            },
            {
                "type": "aws_s3_bucket_policy",
                "name": "audit",
                "values": {
                    "policy": json.dumps(
                        {
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Action": "s3:*",
                                    "Condition": {
                                        "Bool": {"aws:SecureTransport": "false"}
                                    },
                                },
                                {
                                    "Sid": "CloudTrailBucketAclCheck",
                                    "Effect": "Allow",
                                    "Action": "s3:GetBucketAcl",
                                    "Principal": {"Service": "cloudtrail.amazonaws.com"},
                                    "Resource": "arn:aws:s3:::audit-bucket",
                                    "Condition": {
                                        "ArnEquals": {
                                            "aws:SourceArn": (
                                                "arn:aws:cloudtrail:us-east-1:123456789012:"
                                                "trail/honeypot-soc-dev-management-trail"
                                            )
                                        },
                                        "StringEquals": {
                                            "aws:SourceAccount": "123456789012"
                                        },
                                    },
                                },
                                {
                                    "Sid": "CloudTrailWrite",
                                    "Effect": "Allow",
                                    "Action": "s3:PutObject",
                                    "Principal": {"Service": "cloudtrail.amazonaws.com"},
                                    "Resource": (
                                        "arn:aws:s3:::audit-bucket/cloudtrail/AWSLogs/"
                                        "123456789012/*"
                                    ),
                                    "Condition": {
                                        "ArnEquals": {
                                            "aws:SourceArn": (
                                                "arn:aws:cloudtrail:us-east-1:123456789012:"
                                                "trail/honeypot-soc-dev-management-trail"
                                            )
                                        },
                                        "StringEquals": {
                                            "aws:SourceAccount": "123456789012",
                                            "s3:x-amz-acl": "bucket-owner-full-control",
                                        },
                                    },
                                },
                            ]
                        }
                    )
                },
            },
            {
                "type": "aws_cloudwatch_log_group",
                "name": "honeypot",
                "index": "linux_cowrie",
                "values": {
                    "log_group_class": "STANDARD",
                    "retention_in_days": 7,
                    "tags": {"Name": "/honeypot/dev/linux/cowrie", "LogClass": "HoneypotTelemetry"},
                    "tags_all": self.governance_tags(
                        {
                            "Name": "/honeypot/dev/linux/cowrie",
                            "LogClass": "HoneypotTelemetry",
                        }
                    ),
                },
            },
            {
                "type": "aws_instance",
                "name": "cowrie",
                "values": {
                    "metadata_options": [{"http_tokens": "required"}],
                    "root_block_device": [{"encrypted": True}],
                    "tags_all": self.governance_tags(),
                },
            },
        ]
        return {
            "resource_changes": resource_changes,
            "planned_values": {
                "root_module": {
                    "resources": [],
                    "child_modules": [{"resources": resources}],
                }
            },
            "variables": {
                "aws_region": {"value": "us-east-1"},
                "environment": {"value": "dev"},
                "audit_log_retention_days": {"value": 90},
            },
        }

    def run_guard(self, resource_changes):
        return self.run_plan(self.secure_plan(resource_changes))

    def run_plan(self, plan):
        with tempfile.TemporaryDirectory() as directory:
            plan_path = Path(directory) / "plan.json"
            plan_path.write_text(json.dumps(plan), encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(SCRIPT), str(plan_path)],
                capture_output=True,
                text=True,
                check=False,
            )

    def test_allows_create_and_update(self):
        result = self.run_guard([
            {"address": "aws_instance.decoy", "change": {"actions": ["create"]}},
            {"address": "aws_cloudwatch_log_group.logs", "change": {"actions": ["update"]}},
        ])

        self.assertEqual(result.returncode, 0, result.stderr)

    def test_rejects_delete_and_replacement(self):
        result = self.run_guard([
            {"address": "aws_instance.old", "change": {"actions": ["delete"]}},
            {"address": "aws_s3_bucket.audit", "change": {"actions": ["delete", "create"]}},
        ])

        self.assertEqual(result.returncode, 1)
        self.assertIn("aws_instance.old", result.stderr)
        self.assertIn("aws_s3_bucket.audit", result.stderr)

    def test_rejects_insecure_trail_and_instance_metadata(self):
        plan = self.secure_plan([])
        resources = plan["planned_values"]["root_module"]["child_modules"][0]["resources"]
        trail = next(resource for resource in resources if resource["type"] == "aws_cloudtrail")
        trail["values"]["enable_log_file_validation"] = False
        instance = next(resource for resource in resources if resource["type"] == "aws_instance")
        instance["values"]["metadata_options"][0]["http_tokens"] = "optional"

        with tempfile.TemporaryDirectory() as directory:
            plan_path = Path(directory) / "plan.json"
            plan_path.write_text(json.dumps(plan), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(SCRIPT), str(plan_path)],
                capture_output=True,
                text=True,
                check=False,
            )

        self.assertEqual(result.returncode, 1)
        self.assertIn("enable_log_file_validation=true", result.stderr)
        self.assertIn("must require IMDSv2 tokens", result.stderr)

    def test_rejects_audit_delivery_and_retention_gaps(self):
        plan = self.secure_plan([])
        resources = plan["planned_values"]["root_module"]["child_modules"][0]["resources"]
        trail = next(resource for resource in resources if resource["type"] == "aws_cloudtrail")
        trail["values"]["event_selector"][0]["read_write_type"] = "ReadOnly"
        policy_resource = next(
            resource for resource in resources if resource["type"] == "aws_s3_bucket_policy"
        )
        policy = json.loads(policy_resource["values"]["policy"])
        cloudtrail_write = next(
            statement
            for statement in policy["Statement"]
            if statement.get("Sid") == "CloudTrailWrite"
        )
        cloudtrail_write["Condition"]["StringEquals"].pop("aws:SourceAccount")
        policy_resource["values"]["policy"] = json.dumps(policy)
        lifecycle = next(
            resource
            for resource in resources
            if resource["type"] == "aws_s3_bucket_lifecycle_configuration"
        )
        lifecycle["values"]["rule"][0]["expiration"][0]["days"] = 30

        result = self.run_plan(plan)

        self.assertEqual(result.returncode, 1)
        self.assertIn("must capture all management events", result.stderr)
        self.assertIn("must scope CloudTrail writes", result.stderr)
        self.assertIn("configured retention", result.stderr)

    def test_rejects_unapproved_region_and_missing_governance_tag(self):
        plan = self.secure_plan([])
        plan["variables"]["aws_region"]["value"] = "us-west-2"
        resources = plan["planned_values"]["root_module"]["child_modules"][0]["resources"]
        instance = next(resource for resource in resources if resource["type"] == "aws_instance")
        instance["values"]["tags_all"].pop("DataClassification")

        result = self.run_plan(plan)

        self.assertEqual(result.returncode, 1)
        self.assertIn("approved us-east-1 region", result.stderr)
        self.assertIn("DataClassification", result.stderr)

    def test_rejects_cloudwatch_log_group_without_finite_retention(self):
        plan = self.secure_plan([])
        resources = plan["planned_values"]["root_module"]["child_modules"][0]["resources"]
        log_group = next(
            resource for resource in resources if resource["type"] == "aws_cloudwatch_log_group"
        )
        log_group["values"]["retention_in_days"] = None

        result = self.run_plan(plan)

        self.assertEqual(result.returncode, 1)
        self.assertIn("supported finite retention", result.stderr)

    def test_rejects_rules_on_default_security_groups(self):
        plan = self.secure_plan([])
        resources = plan["planned_values"]["root_module"]["child_modules"][0]["resources"]
        default_group = next(
            resource for resource in resources
            if resource["type"] == "aws_default_security_group"
        )
        default_group["values"]["egress"] = [{"ip_protocol": "-1"}]

        result = self.run_plan(plan)

        self.assertEqual(result.returncode, 1)
        self.assertIn("default security group must deny all ingress and egress", result.stderr)

    def test_rejects_default_route_on_private_subnet(self):
        plan = self.secure_plan([])
        resources = plan["planned_values"]["root_module"]["child_modules"][0]["resources"]
        private_table = next(
            resource
            for resource in resources
            if resource["type"] == "aws_route_table"
            and resource["name"] == "private"
            and resource["index"] == "linux"
        )
        private_table["values"]["route"] = [
            {"cidr_block": "0.0.0.0/0", "nat_gateway_id": "nat-example"}
        ]

        result = self.run_plan(plan)

        self.assertEqual(result.returncode, 1)
        self.assertIn("private route tables must have no configured routes", result.stderr)

    def test_rejects_peering_and_non_https_egress(self):
        plan = self.secure_plan([])
        resources = plan["planned_values"]["root_module"]["child_modules"][0]["resources"]
        resources.append({"type": "aws_vpc_peering_connection", "name": "unexpected", "values": {}})
        egress_rule = next(
            resource
            for resource in resources
            if resource["type"] == "aws_vpc_security_group_egress_rule"
        )
        egress_rule["values"]["to_port"] = 8443

        result = self.run_plan(plan)

        self.assertEqual(result.returncode, 1)
        self.assertIn("adds unapproved network connectivity", result.stderr)
        self.assertIn("limited to TCP 443", result.stderr)

    def test_rejects_unscoped_ingress_rules(self):
        plan = self.secure_plan([])
        resources = plan["planned_values"]["root_module"]["child_modules"][0]["resources"]
        resources.append(
            {
                "type": "aws_vpc_security_group_ingress_rule",
                "name": "administration",
                "values": {
                    "ip_protocol": "tcp",
                    "from_port": 22,
                    "to_port": 22,
                    "cidr_ipv4": "0.0.0.0/0",
                },
            }
        )

        result = self.run_plan(plan)

        self.assertEqual(result.returncode, 1)
        self.assertIn("only explicit honeypot listener ingress rules", result.stderr)

    def test_rejects_ssh_listener_on_web_decoy(self):
        plan = self.secure_plan([])
        resources = plan["planned_values"]["root_module"]["child_modules"][0]["resources"]
        resources.append(
            {
                "type": "aws_vpc_security_group_ingress_rule",
                "name": "honeypot_listener",
                "index": "web-22-198.51.100.0-24",
                "values": {
                    "ip_protocol": "tcp",
                    "from_port": 22,
                    "to_port": 22,
                    "cidr_ipv4": "198.51.100.0/24",
                },
            }
        )

        result = self.run_plan(plan)

        self.assertEqual(result.returncode, 1)
        self.assertIn("must match its decoy's TCP listener ports", result.stderr)

    def test_rejects_legacy_security_group_rule_resources(self):
        plan = self.secure_plan([])
        resources = plan["planned_values"]["root_module"]["child_modules"][0]["resources"]
        resources.append(
            {
                "type": "aws_security_group_rule",
                "name": "unexpected",
                "values": {"type": "ingress", "from_port": 22, "to_port": 22},
            }
        )

        result = self.run_plan(plan)

        self.assertEqual(result.returncode, 1)
        self.assertIn("adds unapproved network connectivity", result.stderr)


if __name__ == "__main__":
    unittest.main()
