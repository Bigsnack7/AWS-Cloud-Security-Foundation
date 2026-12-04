from sentinelforge.models import Finding


def scan_cloudtrail(client) -> list[Finding]:
    findings: list[Finding] = []
    trails = client.describe_trails(includeShadowTrails=False).get("trailList", [])
    if not trails:
        return [
            Finding(
                check_id="cloudtrail-no-trail",
                service="cloudtrail",
                resource_id="aws-account",
                severity="CRITICAL",
                title="No CloudTrail trail is configured in the approved region",
                description=(
                    "The scanner found no trail in us-east-1. Organization trails and "
                    "trails in other regions are outside this regional check."
                ),
                remediation="Configure and validate a CloudTrail trail for the account.",
                evidence={"region": "us-east-1"},
            )
        ]

    for trail in trails:
        trail_arn = trail.get("TrailARN", trail.get("Name", "unknown-trail"))
        status = client.get_trail_status(Name=trail_arn)
        if not status.get("IsLogging", False):
            findings.append(
                Finding(
                    check_id="cloudtrail-not-logging",
                    service="cloudtrail",
                    resource_id=trail_arn,
                    severity="CRITICAL",
                    title="CloudTrail trail is not actively logging",
                    description="The trail's current status reports IsLogging=false.",
                    remediation="Review the trail configuration and start logging.",
                    evidence={"is_logging": False},
                )
            )
        if not trail.get("IsMultiRegionTrail", False):
            findings.append(
                Finding(
                    check_id="cloudtrail-single-region",
                    service="cloudtrail",
                    resource_id=trail_arn,
                    severity="HIGH",
                    title="CloudTrail trail does not cover multiple regions",
                    description="The configured trail is not marked as multi-region.",
                    remediation="Review whether a multi-region trail is required for this account.",
                    evidence={"is_multi_region_trail": False},
                )
            )
        if not trail.get("LogFileValidationEnabled", False):
            findings.append(
                Finding(
                    check_id="cloudtrail-log-validation-disabled",
                    service="cloudtrail",
                    resource_id=trail_arn,
                    severity="MEDIUM",
                    title="CloudTrail log-file validation is disabled",
                    description="Digest-file validation is not enabled for this trail.",
                    remediation="Enable log-file validation after reviewing the trail.",
                    evidence={"log_file_validation_enabled": False},
                )
            )
        try:
            detail = client.get_trail(Name=trail_arn)
            trail_detail = detail.get("Trail", trail)
            if not trail_detail.get("KmsKeyId"):
                findings.append(
                    Finding(
                        check_id="cloudtrail-no-kms",
                        service="cloudtrail",
                        resource_id=trail_arn,
                        severity="MEDIUM",
                        title="CloudTrail trail is not configured with a KMS key",
                        description="The trail does not report customer-managed KMS encryption.",
                        remediation=(
                            "Review KMS requirements and cost before assigning a trail key."
                        ),
                        evidence={
                            "kms_key_id": trail_detail.get("KmsKeyId"),
                            "s3_bucket": trail_detail.get("S3BucketName"),
                        },
                    )
                )
        except AttributeError:
            pass
    return findings
