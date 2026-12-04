from botocore.exceptions import ClientError

from sentinelforge.models import Finding

PUBLIC_ACCESS_BLOCK_SETTINGS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


def _is_missing_configuration(error: ClientError, expected_code: str) -> bool:
    return error.response.get("Error", {}).get("Code") == expected_code


def _public_access_block_finding(
    resource_id: str, config: dict[str, bool] | None
) -> Finding | None:
    disabled = [
        name for name in PUBLIC_ACCESS_BLOCK_SETTINGS if not config or not config.get(name, False)
    ]
    if not disabled:
        return None

    return Finding(
        check_id="s3-public-access-block",
        service="s3",
        resource_id=resource_id,
        severity="HIGH",
        title="S3 public-access protections are missing or incomplete",
        description="All four S3 Block Public Access settings should be enabled.",
        remediation=(
            "Review public access requirements, then enable all four Block Public Access settings."
        ),
        evidence={"disabled_settings": disabled},
    )


def scan_s3(client, control_client, account_id: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        account_block = control_client.get_public_access_block(AccountId=account_id)[
            "PublicAccessBlockConfiguration"
        ]
    except ClientError as error:
        if not _is_missing_configuration(error, "NoSuchPublicAccessBlockConfiguration"):
            raise
        account_block = None

    account_finding = _public_access_block_finding("aws-account", account_block)
    if account_finding:
        findings.append(account_finding)
    account_protects_public_access = bool(account_block) and all(
        account_block.get(setting, False) for setting in PUBLIC_ACCESS_BLOCK_SETTINGS
    )

    paginator = client.get_paginator("list_buckets")
    for page in paginator.paginate():
        for bucket in page.get("Buckets", []):
            name = bucket["Name"]
            location = client.get_bucket_location(Bucket=name).get("LocationConstraint")
            bucket_region = location or "us-east-1"
            bucket_arn = f"arn:aws:s3:::{name}"

            try:
                bucket_block = client.get_public_access_block(Bucket=name)[
                    "PublicAccessBlockConfiguration"
                ]
            except ClientError as error:
                if not _is_missing_configuration(error, "NoSuchPublicAccessBlockConfiguration"):
                    raise
                bucket_block = None

            if not account_protects_public_access:
                bucket_finding = _public_access_block_finding(bucket_arn, bucket_block)
                if bucket_finding:
                    findings.append(bucket_finding)

            try:
                policy_status = client.get_bucket_policy_status(Bucket=name)
                if policy_status.get("PolicyStatus", {}).get("IsPublic", False):
                    findings.append(
                        Finding(
                            check_id="s3-bucket-policy-public",
                            service="s3",
                            resource_id=bucket_arn,
                            severity="HIGH",
                            title="S3 bucket policy allows public access",
                            description="AWS reports that the bucket policy is public.",
                            remediation=(
                                "Remove public principals or public actions from the bucket policy."
                            ),
                            evidence={"policy_status": "public"},
                        )
                    )
            except AttributeError:
                pass
            except ClientError as error:
                code = error.response.get("Error", {}).get("Code")
                if code not in ("NoSuchBucketPolicy", "NoSuchPolicy"):
                    raise

            try:
                encryption = client.get_bucket_encryption(Bucket=name)
            except ClientError as error:
                if not _is_missing_configuration(
                    error, "ServerSideEncryptionConfigurationNotFoundError"
                ):
                    raise
                encryption = None
            if encryption is None:
                findings.append(
                    Finding(
                        check_id="s3-default-encryption",
                        service="s3",
                        resource_id=bucket_arn,
                        severity="HIGH",
                        title="S3 bucket default encryption is not configured",
                        description=(
                            "No explicit bucket-level default encryption rule was returned."
                        ),
                        remediation=(
                            "Set S3 default encryption. This changes future object writes; "
                            "it does not encrypt existing objects."
                        ),
                        evidence={"bucket_region": bucket_region},
                    )
                )
            else:
                rules = encryption.get("Rules", [])
                algorithm = (
                    rules[0].get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm")
                    if rules
                    else None
                )
                if algorithm not in ("AES256", "aws:kms"):
                    findings.append(
                        Finding(
                            check_id="s3-unexpected-encryption-type",
                            service="s3",
                            resource_id=bucket_arn,
                            severity="MEDIUM",
                            title="S3 bucket has an unexpected default encryption type",
                            description=(
                                "Default encryption is configured but not SSE-S3 or aws:kms."
                            ),
                            remediation=(
                                "Set an approved SSE-S3 or aws:kms default encryption rule."
                            ),
                            evidence={"bucket_region": bucket_region, "algorithm": algorithm},
                        )
                    )

            try:
                versioning = client.get_bucket_versioning(Bucket=name)
            except ClientError:
                raise
            if versioning.get("Status") != "Enabled":
                findings.append(
                    Finding(
                        check_id="s3-versioning-disabled",
                        service="s3",
                        resource_id=bucket_arn,
                        severity="MEDIUM",
                        title="S3 bucket versioning is disabled",
                        description="Object deletion and overwrite recovery are not protected.",
                        remediation="Enable bucket versioning.",
                        evidence={
                            "bucket_region": bucket_region,
                            "versioning_status": versioning.get("Status", "Disabled"),
                        },
                    )
                )

    return findings
