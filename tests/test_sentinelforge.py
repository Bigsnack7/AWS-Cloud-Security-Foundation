import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from botocore.exceptions import ClientError

from sentinelforge.aws_readonly import ReadOnlyAWSClient, ReadOnlyAWSError
from sentinelforge.checks.cloudtrail import scan_cloudtrail
from sentinelforge.checks.ec2 import scan_ec2
from sentinelforge.checks.registry import build_check_registry
from sentinelforge.checks.s3 import scan_s3
from sentinelforge.exceptions import apply_exceptions
from sentinelforge.models import Finding
from sentinelforge.policy import load_severity_policy
from sentinelforge.remediator import (
    remediate_ebs_default_encryption,
    remediate_s3_default_encryption,
    remediate_s3_public_access_block,
    remediate_s3_versioning,
    rollback_s3_default_encryption,
)
from sentinelforge.reporting import mask_account_id, write_json, write_jsonl
from sentinelforge.scanner import scan_account
from sentinelforge.scoring import calculate_risk, evaluate_gate, gate_failed


def aws_error(code):
    return ClientError({"Error": {"Code": code, "Message": "test"}}, "TestOperation")


class FakePaginator:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self):
        return self.pages


class FakeS3:
    def __init__(self, encryption=None, bucket_region=None):
        self.encryption = encryption
        self.bucket_region = bucket_region
        self.put_calls = []

    def get_paginator(self, operation):
        if operation != "list_buckets":
            raise AssertionError(f"Unexpected S3 paginator: {operation}")
        return FakePaginator([{"Buckets": [{"Name": "example-bucket"}]}])

    def get_bucket_location(self, **_request):
        if _request.get("Bucket") != "example-bucket":
            raise AssertionError("Unexpected bucket lookup")
        return {"LocationConstraint": self.bucket_region}

    def get_bucket_encryption(self, **_request):
        if _request.get("Bucket") != "example-bucket":
            raise AssertionError("Unexpected bucket lookup")
        if self.encryption is not None:
            return self.encryption
        raise aws_error("ServerSideEncryptionConfigurationNotFoundError")

    def put_bucket_encryption(self, **request):
        self.put_calls.append(request)

    def get_bucket_website(self, **_request):
        raise aws_error("NoSuchWebsiteConfiguration")

    def delete_bucket_encryption(self, **request):
        self.put_calls.append({"delete_bucket_encryption": request})

    def get_bucket_versioning(self, **_request):
        return {"Status": "Enabled"}

    def put_bucket_versioning(self, **request):
        self.put_calls.append(request)

    def get_public_access_block(self, **request):
        if request.get("AccountId"):
            raise AssertionError("Account-level block belongs to s3control")
        if request.get("Bucket") != "example-bucket":
            raise AssertionError("Unexpected bucket lookup")
        return {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }
        }

    def put_public_access_block(self, **request):
        self.put_calls.append(request)

    def delete_public_access_block(self, **request):
        self.put_calls.append({"delete_public_access_block": request})


class FakeEC2:
    def get_ebs_encryption_by_default(self):
        return {"EbsEncryptionByDefault": True}

    def enable_ebs_encryption_by_default(self):
        self.enabled = True

    def disable_ebs_encryption_by_default(self):
        self.disabled = True

    def get_paginator(self, operation):
        if operation == "describe_security_groups":
            return FakePaginator(
                [
                    {
                        "SecurityGroups": [
                            {
                                "GroupId": "sg-test",
                                "GroupName": "intentional-decoy",
                                "IpPermissions": [
                                    {
                                        "IpProtocol": "tcp",
                                        "FromPort": 22,
                                        "ToPort": 22,
                                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                                    }
                                ],
                            }
                        ]
                    }
                ]
            )
        if operation == "describe_volumes":
            return FakePaginator(
                [
                    {
                        "Volumes": [
                            {
                                "VolumeId": "vol-test",
                                "Encrypted": False,
                                "State": "available",
                                "AvailabilityZone": "us-east-1a",
                                "Attachments": [],
                            }
                        ]
                    }
                ]
            )
        raise AssertionError(f"Unexpected EC2 paginator: {operation}")


class FakeS3Control:
    def get_public_access_block(self, **request):
        if request.get("AccountId") != "123456789012":
            raise AssertionError("Unexpected account-level S3 control lookup")
        return {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }
        }


class FakeCloudTrail:
    def describe_trails(self, **_request):
        if _request.get("includeShadowTrails") is not False:
            raise AssertionError("Unexpected CloudTrail lookup")
        return {
            "trailList": [
                {
                    "TrailARN": "arn:aws:cloudtrail:us-east-1:123456789012:trail/test",
                    "IsMultiRegionTrail": True,
                    "LogFileValidationEnabled": True,
                }
            ]
        }

    def get_trail_status(self, **_request):
        if not _request.get("Name", "").startswith("arn:aws:cloudtrail:"):
            raise AssertionError("Unexpected CloudTrail trail status lookup")
        return {"IsLogging": True}


class FakeIAM:
    def get_account_password_policy(self):
        return {
            "PasswordPolicy": {
                "MinimumPasswordLength": 14,
                "RequireSymbols": True,
                "RequireNumbers": True,
                "RequireUppercaseCharacters": True,
                "RequireLowercaseCharacters": True,
            }
        }

    def get_paginator(self, operation):
        if operation == "list_users":
            return FakePaginator([{"Users": []}])
        raise AssertionError(f"Unexpected IAM paginator: {operation}")

    def generate_credential_report(self):
        raise aws_error("AccessDenied")


class FakeSTS:
    def __init__(self, account="123456789012"):
        self.account = account

    def get_caller_identity(self):
        return {"Account": self.account, "Arn": "arn:aws:iam::123456789012:role/test"}


class FakeSession:
    def __init__(self, encryption=None, account="123456789012", bucket_region=None):
        self.s3 = FakeS3(encryption, bucket_region)
        self.s3control = FakeS3Control()
        self.ec2 = FakeEC2()
        self.cloudtrail = FakeCloudTrail()
        self.iam = FakeIAM()
        self.sts = FakeSTS(account)
        self.put_calls = self.s3.put_calls

    def client(self, name, region_name):
        if region_name != "us-east-1":
            raise AssertionError(f"Unexpected AWS region: {region_name}")
        if name == "sts":
            return self.sts
        if name == "s3":
            return self.s3
        if name == "s3control":
            return self.s3control
        if name == "ec2":
            return self.ec2
        if name == "cloudtrail":
            return self.cloudtrail
        if name == "iam":
            return self.iam
        raise AssertionError(f"Unexpected AWS client: {name}")


class SentinelForgeTests(unittest.TestCase):
    def test_check_registry_exposes_interface_and_required_permissions(self):
        registry = build_check_registry()
        self.assertEqual(
            {"S3-POSTURE", "EC2-EBS-POSTURE", "CLOUDTRAIL-POSTURE", "IAM-POSTURE"},
            set(registry),
        )
        for check in registry.values():
            self.assertTrue(check.check_id)
            self.assertTrue(check.service)
            self.assertGreater(len(check.required_permissions), 0)
            self.assertTrue(callable(check.run))

    def test_severity_policy_is_single_source_for_weights_and_gate(self):
        policy = load_severity_policy()
        self.assertEqual("FAIL", policy["levels"]["CRITICAL"]["gate"])
        self.assertEqual("FAIL", policy["levels"]["HIGH"]["gate"])
        self.assertEqual("WARN", policy["levels"]["MEDIUM"]["gate"])
        high = Finding(
            "high",
            "s3",
            "bucket",
            "HIGH",
            "title",
            "detail",
            "fix",
            {},
        )
        medium = Finding(
            "medium",
            "s3",
            "bucket",
            "MEDIUM",
            "title",
            "detail",
            "fix",
            {},
        )
        self.assertEqual("FAIL", evaluate_gate([high])["result"])
        self.assertEqual("WARN", evaluate_gate([medium])["result"])

    def test_readonly_wrapper_allows_reads_and_generate_report_but_blocks_mutations(self):
        class FakeReadOnlyClient:
            def get_bucket_location(self, **kwargs):
                return {"LocationConstraint": "us-east-1"}

            def generate_credential_report(self):
                return {"State": "COMPLETE"}

            def put_bucket_encryption(self, **kwargs):
                raise AssertionError("Mutation should be blocked")

        client = ReadOnlyAWSClient(FakeReadOnlyClient(), "s3")
        self.assertEqual(
            "us-east-1",
            client.get_bucket_location(Bucket="example")["LocationConstraint"],
        )
        report_client = ReadOnlyAWSClient(
            type(
                "IamClient",
                (),
                {"generate_credential_report": lambda self: {"State": "COMPLETE"}},
            )(),
            "iam",
        )
        self.assertEqual("COMPLETE", report_client.generate_credential_report()["State"])
        with self.assertRaises(ReadOnlyAWSError):
            client.put_bucket_encryption(Bucket="example")

    def test_published_reports_mask_account_but_local_reports_keep_full_id(self):
        report = {
            "schema_version": "1.0",
            "tool": "AWS SentinelForge",
            "scan": {"account_id": "123456789012", "region": "us-east-1"},
            "risk": calculate_risk([]),
            "findings": [],
        }
        with tempfile.TemporaryDirectory() as directory:
            local = Path(directory) / "local.json"
            published = Path(directory) / "published.json"
            write_json(report, local)
            write_json(report, published, published=True)
            local_id = json.loads(local.read_text())["scan"]["account_id"]
            published_id = json.loads(published.read_text())["scan"]["account_id"]
        self.assertEqual("123456789012", local_id)
        self.assertEqual("1234****9012", published_id)
        self.assertEqual("1234****9012", mask_account_id("123456789012"))

    def test_scanner_uses_only_read_calls_and_surfaces_known_findings(self):
        session = FakeSession()
        report = scan_account(session=session)

        checks = {finding["check_id"] for finding in report["findings"]}
        self.assertIn("s3-default-encryption", checks)
        self.assertIn("ec2-public-ingress", checks)
        self.assertIn("ec2-unencrypted-ebs-volume", checks)
        self.assertTrue(report["scan"]["read_only"])
        self.assertEqual("123456789012", report["scan"]["account_id"])
        self.assertEqual(0, len(session.put_calls))
        for finding in report["findings"]:
            for field in (
                "finding_id",
                "check_id",
                "service",
                "resource_id",
                "title",
                "description",
                "severity",
                "evidence",
                "remediation",
                "scan_timestamp",
                "account_id",
                "region",
                "status",
            ):
                self.assertIn(field, finding)

    def test_scanner_refuses_non_approved_region_before_aws_calls(self):
        with self.assertRaisesRegex(ValueError, "locked to us-east-1"):
            scan_account(session=object(), region="us-west-2")

    def test_permission_error_is_returned_as_explicit_error_check_result(self):
        class DeniedSession(FakeSession):
            def client(self, name, region_name):
                if name == "sts":
                    return self.sts
                if name in {"s3", "s3control", "ec2", "cloudtrail", "iam"}:

                    class DeniedClient:
                        def __getattr__(self, _operation):
                            def denied(**_kwargs):
                                raise aws_error("AccessDenied")

                            return denied

                    return DeniedClient()
                raise AssertionError(f"Unexpected AWS client: {name}")

        report = scan_account(session=DeniedSession())
        error_results = [item for item in report["check_results"] if item["status"] == "ERROR"]
        self.assertGreaterEqual(len(error_results), 1)
        self.assertIn("error_code", error_results[0])
        self.assertTrue(all("PASSED" not in item["status"] for item in error_results))

    def test_honeypot_listener_exception_is_explicit_and_does_not_hide_other_findings(self):
        report = {
            "findings": [
                {
                    "check_id": "ec2-public-ingress",
                    "resource_id": "sg-123",
                    "evidence": {"group_name": "honeypot-soc-dev-linux-honeypot"},
                    "disposition": "FINDING",
                },
                {
                    "check_id": "ec2-unencrypted-ebs-volume",
                    "resource_id": "vol-123",
                    "evidence": {},
                    "disposition": "FINDING",
                },
            ]
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "exceptions.json"
            path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "exceptions": [
                            {
                                "id": "HONEY-LISTENER-EC2-001",
                                "check_id": "ec2-public-ingress",
                                "resource_id": "*",
                                "group_name": "honeypot-soc-dev-*",
                                "owner": "Repository owner",
                                "reason": "Intentional decoy listener",
                                "created_date": "2026-12-04",
                                "expires_at": "2027-02-02",
                                "evidence_link": "docs/live-evidence/README.md",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            report = apply_exceptions(report, path)

        self.assertEqual(
            "ACCEPTED_EXCEPTION",
            report["findings"][0]["disposition"],
        )
        self.assertEqual("FINDING", report["findings"][1]["disposition"])

    def test_expired_exception_is_reported_as_a_gate_violation(self):
        report = {"findings": []}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "exceptions.yaml"
            path.write_text(
                """
schema_version: "1.0"
exceptions:
  - id: EXPIRED
    check_id: ec2-public-ingress
    resource_id: "*"
    owner: Test owner
    reason: Expired test
    created_date: "2025-01-01"
    expires_at: "2025-02-01"
    evidence_link: docs/live-evidence/README.md
""",
                encoding="utf-8",
            )
            report = apply_exceptions(report, path)
        self.assertGreaterEqual(
            len(report["exceptions"]["violations"]),
            1,
        )

    def test_s3_access_denial_is_not_reported_as_missing_configuration(self):
        class DeniedS3Control:
            def get_public_access_block(self, **request):
                if request.get("AccountId") != "123456789012":
                    raise AssertionError("Unexpected account-level S3 control lookup")
                raise aws_error("AccessDenied")

        with self.assertRaises(ClientError):
            scan_s3(FakeS3(), DeniedS3Control(), "123456789012")

    def test_account_level_public_access_block_covers_incomplete_bucket_settings(self):
        client = FakeS3()

        def missing_bucket_block(**request):
            self.assertEqual("example-bucket", request.get("Bucket"))
            raise aws_error("NoSuchPublicAccessBlockConfiguration")

        client.get_public_access_block = missing_bucket_block
        self.assertNotIn(
            "s3-public-access-block",
            {finding.check_id for finding in scan_s3(client, FakeS3Control(), "123456789012")},
        )

    def test_cloudtrail_absence_is_critical(self):
        class NoTrails:
            def describe_trails(self, includeShadowTrails):
                if includeShadowTrails:
                    raise AssertionError("Unexpected CloudTrail lookup")
                return {"trailList": []}

        findings = scan_cloudtrail(NoTrails())
        self.assertEqual("CRITICAL", findings[0].severity)
        self.assertEqual("cloudtrail-no-trail", findings[0].check_id)

    def test_ec2_pagination_reads_all_volumes(self):
        class PaginatedEC2(FakeEC2):
            def get_paginator(self, operation):
                if operation == "describe_security_groups":
                    return FakePaginator([])
                if operation == "describe_volumes":
                    return FakePaginator(
                        [
                            {"Volumes": []},
                            {
                                "Volumes": [
                                    {
                                        "VolumeId": "vol-second",
                                        "Encrypted": False,
                                        "Attachments": [],
                                    }
                                ]
                            },
                        ]
                    )
                raise AssertionError(f"Unexpected EC2 paginator: {operation}")

        client = PaginatedEC2()
        findings = scan_ec2(client)
        self.assertIn("vol-second", {item.resource_id for item in findings})

    def test_risk_score_and_severity_gate_are_deterministic(self):
        high = Finding("x", "s3", "bucket", "high", "title", "detail", "fix", {})
        medium = Finding("y", "ec2", "volume", "medium", "title", "detail", "fix", {})

        self.assertEqual(78, calculate_risk([high, medium])["score"])
        self.assertTrue(gate_failed([high, medium], "high"))
        self.assertFalse(gate_failed([medium], "high"))

    def test_report_outputs_have_json_and_audit_jsonl_records(self):
        report = {
            "schema_version": "1.0",
            "tool": "AWS SentinelForge",
            "scan": {"account_id": "123456789012", "region": "us-east-1"},
            "risk": calculate_risk([]),
            "findings": [],
        }
        with tempfile.TemporaryDirectory() as directory:
            json_path = Path(directory) / "report.json"
            jsonl_path = Path(directory) / "audit.jsonl"
            write_json(report, json_path)
            write_jsonl(report, jsonl_path)
            self.assertEqual(report, json.loads(json_path.read_text(encoding="utf-8")))
            records = [
                json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines()
            ]
        self.assertEqual(["scan_summary"], [item["record_type"] for item in records])

    def test_remediator_defaults_to_dry_run_and_requires_allowlist(self):
        session = FakeSession()
        with patch.dict(os.environ, {"SENTINELFORGE_REMEDIATION_BUCKETS": "example-bucket"}):
            with tempfile.TemporaryDirectory() as directory:
                audit_path = Path(directory) / "audit.jsonl"
                result = remediate_s3_default_encryption(
                    bucket="example-bucket",
                    expected_account="123456789012",
                    confirm_account=None,
                    confirm_bucket=None,
                    apply=False,
                    session=session,
                    audit_path=audit_path,
                )
                self.assertEqual("planned", result["status"])
                self.assertEqual(0, len(session.put_calls))
                self.assertEqual("remediation", json.loads(audit_path.read_text())["record_type"])

    def test_remediator_apply_requires_dual_confirmation_and_account_match(self):
        session = FakeSession()
        with patch.dict(os.environ, {"SENTINELFORGE_REMEDIATION_BUCKETS": "example-bucket"}):
            with self.assertRaisesRegex(ValueError, "exact"):
                remediate_s3_default_encryption(
                    "example-bucket",
                    "123456789012",
                    None,
                    None,
                    True,
                    session=session,
                    confirm_action=None,
                )
            with self.assertRaisesRegex(ValueError, "does not match"):
                remediate_s3_default_encryption(
                    "example-bucket",
                    "000000000000",
                    "000000000000",
                    "example-bucket",
                    True,
                    session=session,
                    confirm_action="SET_DEFAULT_ENCRYPTION:example-bucket",
                )
        self.assertEqual(0, len(session.put_calls))

    def test_remediator_rejects_bucket_outside_approved_region(self):
        session = FakeSession(bucket_region="us-west-2")
        with patch.dict(os.environ, {"SENTINELFORGE_REMEDIATION_BUCKETS": "example-bucket"}):
            with self.assertRaisesRegex(ValueError, "outside the approved region"):
                remediate_s3_default_encryption(
                    "example-bucket",
                    "123456789012",
                    None,
                    None,
                    False,
                    session=session,
                )
        self.assertEqual(0, len(session.put_calls))

    def test_remediator_applies_only_to_allowlisted_bucket_and_audits_change(self):
        session = FakeSession()
        with patch.dict(os.environ, {"SENTINELFORGE_REMEDIATION_BUCKETS": "example-bucket"}):
            with tempfile.TemporaryDirectory() as directory:
                audit_path = Path(directory) / "audit.jsonl"
                result = remediate_s3_default_encryption(
                    bucket="example-bucket",
                    expected_account="123456789012",
                    confirm_account="123456789012",
                    confirm_bucket="example-bucket",
                    apply=True,
                    session=session,
                    audit_path=audit_path,
                    rollback_path=Path(directory) / "rollback.json",
                    confirm_action="SET_DEFAULT_ENCRYPTION:example-bucket",
                )
                self.assertEqual("applied", result["status"])
                self.assertEqual(
                    "AES256",
                    session.put_calls[0]["ServerSideEncryptionConfiguration"]["Rules"][0][
                        "ApplyServerSideEncryptionByDefault"
                    ]["SSEAlgorithm"],
                )
                self.assertEqual("applied", json.loads(audit_path.read_text())["status"])

    def test_remediator_refuses_protected_resource_and_logs_actor(self):
        session = FakeSession()
        env = {
            "SENTINELFORGE_REMEDIATION_BUCKETS": "honeypot-soc-dev-audit",
            "SENTINELFORGE_PROTECTED_RESOURCE_PATTERNS": ("arn:aws:s3:::honeypot-soc-dev-audit"),
        }
        with patch.dict(os.environ, env):
            with tempfile.TemporaryDirectory() as directory:
                audit_path = Path(directory) / "audit.jsonl"
                with self.assertRaisesRegex(ValueError, "protected"):
                    remediate_s3_default_encryption(
                        bucket="honeypot-soc-dev-audit",
                        expected_account="123456789012",
                        confirm_account="123456789012",
                        confirm_bucket="honeypot-soc-dev-audit",
                        apply=True,
                        session=session,
                        audit_path=audit_path,
                        confirm_action="SET_DEFAULT_ENCRYPTION:honeypot-soc-dev-audit",
                    )
                record = json.loads(audit_path.read_text())
        self.assertEqual("refused-protected", record["status"])
        self.assertIn("actor_arn", record)
        self.assertEqual("BLOCKED", record["result"])

    def test_remediator_refuses_website_dependency_without_stronger_confirmation(self):
        session = FakeSession()
        session.s3.get_bucket_website = lambda **_request: {
            "IndexDocument": {"Suffix": "index.html"}
        }
        with patch.dict(os.environ, {"SENTINELFORGE_REMEDIATION_BUCKETS": "example-bucket"}):
            with tempfile.TemporaryDirectory() as directory:
                audit_path = Path(directory) / "audit.jsonl"
                with self.assertRaisesRegex(ValueError, "website"):
                    remediate_s3_default_encryption(
                        bucket="example-bucket",
                        expected_account="123456789012",
                        confirm_account="123456789012",
                        confirm_bucket="example-bucket",
                        apply=True,
                        session=session,
                        audit_path=audit_path,
                        confirm_action="SET_DEFAULT_ENCRYPTION:example-bucket",
                    )
        self.assertEqual(0, len(session.put_calls))

    def test_remediation_can_rollback_captured_prechange_state(self):
        session = FakeSession()
        with patch.dict(os.environ, {"SENTINELFORGE_REMEDIATION_BUCKETS": "example-bucket"}):
            with tempfile.TemporaryDirectory() as directory:
                rollback_path = Path(directory) / "rollback.json"
                audit_path = Path(directory) / "audit.jsonl"
                remediate_s3_default_encryption(
                    bucket="example-bucket",
                    expected_account="123456789012",
                    confirm_account="123456789012",
                    confirm_bucket="example-bucket",
                    apply=True,
                    session=session,
                    audit_path=audit_path,
                    rollback_path=rollback_path,
                    confirm_action="SET_DEFAULT_ENCRYPTION:example-bucket",
                )
                result = rollback_s3_default_encryption(
                    bucket="example-bucket",
                    expected_account="123456789012",
                    confirm_account="123456789012",
                    confirm_bucket="example-bucket",
                    confirm_action="ROLLBACK_DEFAULT_ENCRYPTION:example-bucket",
                    rollback_path=rollback_path,
                    audit_path=audit_path,
                    session=session,
                )
        self.assertEqual("rolled-back", result["status"])
        self.assertTrue(any("delete_bucket_encryption" in call for call in session.put_calls))

    def test_s3_public_access_and_versioning_actions_are_dry_run_by_default(self):
        session = FakeSession()
        with patch.dict(
            os.environ,
            {"SENTINELFORGE_REMEDIATION_BUCKETS": "example-bucket"},
        ):
            with tempfile.TemporaryDirectory() as directory:
                public = remediate_s3_public_access_block(
                    bucket="example-bucket",
                    expected_account="123456789012",
                    confirm_account=None,
                    confirm_action=None,
                    apply=False,
                    session=session,
                    audit_path=Path(directory) / "audit.jsonl",
                )
                versioning = remediate_s3_versioning(
                    bucket="example-bucket",
                    expected_account="123456789012",
                    confirm_account=None,
                    confirm_action=None,
                    apply=False,
                    session=session,
                    audit_path=Path(directory) / "audit.jsonl",
                )
        self.assertEqual("PLANNED", public["result"])
        self.assertEqual("PLANNED", versioning["result"])
        self.assertEqual(0, len(session.put_calls))

    def test_ebs_default_encryption_requires_region_action_confirmation(self):
        session = FakeSession()
        with self.assertRaisesRegex(ValueError, "exact"):
            remediate_ebs_default_encryption(
                expected_account="123456789012",
                confirm_account="123456789012",
                confirm_action=None,
                apply=True,
                session=session,
            )
        with tempfile.TemporaryDirectory() as directory:
            result = remediate_ebs_default_encryption(
                expected_account="123456789012",
                confirm_account="123456789012",
                confirm_action="ENABLE_EBS_DEFAULT_ENCRYPTION:us-east-1",
                apply=True,
                session=session,
                audit_path=Path(directory) / "audit.jsonl",
                rollback_path=Path(directory) / "rollback.json",
            )
        self.assertEqual("applied", result["status"])


if __name__ == "__main__":
    unittest.main()
