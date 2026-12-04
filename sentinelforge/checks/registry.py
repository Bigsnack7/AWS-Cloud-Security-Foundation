from sentinelforge.checks.base import Check, CheckContext
from sentinelforge.checks.cloudtrail import scan_cloudtrail
from sentinelforge.checks.ec2 import scan_ec2
from sentinelforge.checks.iam import scan_iam
from sentinelforge.checks.s3 import scan_s3
from sentinelforge.models import Finding


class S3Check:
    check_id = "S3-POSTURE"
    service = "s3"
    required_permissions = (
        "s3:ListAllMyBuckets",
        "s3:GetAccountPublicAccessBlock",
        "s3:GetBucketLocation",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketVersioning",
        "s3:GetBucketPolicyStatus",
    )

    def run(self, context: CheckContext) -> list[Finding]:
        return scan_s3(
            context.clients["s3"],
            context.clients["s3control"],
            context.account_id,
        )


class EC2Check:
    check_id = "EC2-EBS-POSTURE"
    service = "ec2"
    required_permissions = (
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeVolumes",
        "ec2:GetEbsEncryptionByDefault",
    )

    def run(self, context: CheckContext) -> list[Finding]:
        return scan_ec2(context.clients["ec2"])


class CloudTrailCheck:
    check_id = "CLOUDTRAIL-POSTURE"
    service = "cloudtrail"
    required_permissions = (
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "cloudtrail:GetTrail",
    )

    def run(self, context: CheckContext) -> list[Finding]:
        return scan_cloudtrail(context.clients["cloudtrail"])


class IAMCheck:
    check_id = "IAM-POSTURE"
    service = "iam"
    required_permissions = (
        "iam:GetAccountPasswordPolicy",
        "iam:ListUsers",
        "iam:ListAccessKeys",
        "iam:GetAccessKeyLastUsed",
        "iam:GenerateCredentialReport",
        "iam:GetCredentialReport",
        "iam:ListPolicies",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
    )

    def run(self, context: CheckContext) -> list[Finding]:
        return scan_iam(context.clients["iam"])


def build_check_registry() -> dict[str, Check]:
    checks = (S3Check(), EC2Check(), CloudTrailCheck(), IAMCheck())
    return {check.check_id: check for check in checks}
