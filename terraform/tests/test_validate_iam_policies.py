import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
import importlib.util

SPEC = importlib.util.spec_from_file_location(
    "validate_iam_policies",
    Path(__file__).parents[1] / "scripts" / "validate-iam-policies.py",
)
validate_iam_policies = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(validate_iam_policies)


class IamPolicyValidationTests(unittest.TestCase):
    def test_extracts_rendered_managed_and_inline_policies(self):
        plan = {
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_iam_policy.role",
                            "type": "aws_iam_policy",
                            "values": {"policy": json.dumps({"Statement": []})},
                        },
                        {
                            "address": "aws_iam_role.service",
                            "type": "aws_iam_role",
                            "values": {"assume_role_policy": json.dumps({"Statement": []})},
                        },
                    ],
                    "child_modules": [
                        {
                            "resources": [
                                {
                                    "address": "module.iam.aws_iam_role_policy.inline",
                                    "type": "aws_iam_role_policy",
                                    "values": {"role": "example-role", "policy": json.dumps({"Statement": []})},
                                }
                            ]
                        }
                    ],
                }
            }
        }

        policies = validate_iam_policies._policy_documents(plan)

        self.assertEqual(len(policies), 3)

    def test_rejects_managed_policy_over_the_aws_size_limit(self):
        policy = json.dumps(
            {
                "Statement": [
                    {
                        "Sid": "x" * 6200,
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": "*",
                    }
                ]
            }
        )
        plan = {
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_iam_policy.large",
                            "type": "aws_iam_policy",
                            "values": {"policy": policy},
                        }
                    ]
                }
            }
        }

        with self.assertRaisesRegex(ValueError, "managed policy size limit"):
            validate_iam_policies._policy_documents(plan)

    def test_rejects_inline_policies_over_the_per_role_aws_size_limit(self):
        policy = json.dumps(
            {
                "Statement": [
                    {
                        "Sid": "x" * 5200,
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": "*",
                    }
                ]
            }
        )
        plan = {
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_iam_role_policy.first",
                            "type": "aws_iam_role_policy",
                            "values": {"role": "example-role", "policy": policy},
                        },
                        {
                            "address": "aws_iam_role_policy.second",
                            "type": "aws_iam_role_policy",
                            "values": {"role": "example-role", "policy": policy},
                        },
                    ]
                }
            }
        }

        with self.assertRaisesRegex(ValueError, "inline policies for role example-role"):
            validate_iam_policies._policy_documents(plan)

    def test_rejects_wildcard_write_actions_but_allows_read_action_families(self):
        policy = {
            "Statement": [
                {
                    "Sid": "Read",
                    "Action": ["ec2:Describe*", "iam:Get*", "s3:GetBucket*", "s3:ListBucket*"],
                    "Effect": "Allow",
                },
                {"Sid": "Write", "Action": ["ec2:*"], "Effect": "Allow"},
            ]
        }

        violations = validate_iam_policies._wildcard_action_violations("plan-policy", policy)

        self.assertEqual(len(violations), 1)
        self.assertIn("ec2:*", violations[0])

    @patch.object(validate_iam_policies.subprocess, "run")
    def test_passes_policy_type_once_to_access_analyzer(self, run):
        run.return_value.returncode = 0
        run.return_value.stdout = json.dumps({"findings": []})
        run.return_value.stderr = ""

        failures, warnings = validate_iam_policies._validate_with_access_analyzer(
            {"Statement": []},
            "us-east-1",
            "IDENTITY_POLICY",
            None,
        )

        command = run.call_args.args[0]
        self.assertEqual(command.count("--policy-type"), 1)
        self.assertEqual(command[command.index("--policy-type") + 1], "IDENTITY_POLICY")
        self.assertEqual(failures, [])
        self.assertEqual(warnings, [])


if __name__ == "__main__":
    unittest.main()
