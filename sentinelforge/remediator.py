import json
import os
from datetime import datetime, timezone
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

from sentinelforge.reporting import mask_account_id
from sentinelforge.scanner import APPROVED_REGION


def allowed_buckets() -> set[str]:
    return {
        name.strip()
        for name in os.environ.get("SENTINELFORGE_REMEDIATION_BUCKETS", "").split(",")
        if name.strip()
    }


def protected_resource_patterns() -> list[str]:
    patterns = [
        "arn:aws:s3:::*tf*",
        "arn:aws:s3:::*-audit*",
        "arn:aws:cloudtrail:*:*:trail/*",
        "arn:aws:iam::*:role/sentinelforge-*",
        "arn:aws:iam::*:role/honeypot-soc-dev-github-*",
        "arn:aws:iam::*:oidc-provider/token.actions.githubusercontent.com",
    ]
    configured = os.environ.get("SENTINELFORGE_PROTECTED_RESOURCE_PATTERNS", "")
    patterns.extend(name.strip() for name in configured.split(",") if name.strip())

    exceptions_path = Path("config/exceptions.yaml")
    if not exceptions_path.exists():
        exceptions_path = Path("config/sentinelforge-exceptions.json")
    if exceptions_path.exists():
        if exceptions_path.suffix.lower() in (".yaml", ".yml"):
            import yaml

            document = yaml.safe_load(exceptions_path.read_text(encoding="utf-8"))
        else:
            document = json.loads(exceptions_path.read_text(encoding="utf-8"))
        for exception in document.get("exceptions", []):
            resource = exception.get("resource_id")
            if resource and resource not in ("*", ""):
                patterns.append(resource)
    return patterns


def _matches_protected(resource_arn: str) -> str | None:
    import fnmatch

    for pattern in protected_resource_patterns():
        if fnmatch.fnmatch(resource_arn, pattern) or fnmatch.fnmatch(
            resource_arn.lower(), pattern.lower()
        ):
            return pattern
    return None


def _actor(session, published: bool) -> tuple[str, str]:
    caller = session.client("sts", region_name=APPROVED_REGION).get_caller_identity()
    return caller["Account"], caller["Arn"]


def _record_audit(
    audit_path: str | Path,
    *,
    action: str,
    resource: str,
    account_id: str,
    actor_arn: str,
    old_state,
    new_state,
    result: str,
    status: str,
    published: bool = False,
    extra: dict | None = None,
) -> dict:
    record = {
        "record_type": "remediation",
        "schema_version": "1.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "resource": resource,
        "actor_arn": actor_arn,
        "account_id": mask_account_id(account_id) if published else account_id,
        "region": APPROVED_REGION,
        "old_state": old_state,
        "new_state": new_state,
        "status": status,
        "result": result,
    }
    if extra:
        record.update(extra)
    _append_audit(audit_path, record)
    return record


def remediate_s3_default_encryption(
    bucket: str,
    expected_account: str,
    confirm_account: str | None,
    confirm_bucket: str | None,
    apply: bool,
    session=None,
    audit_path: str | Path = "sentinelforge-remediation.jsonl",
    published: bool = False,
    rollback_path: str | Path = "sentinelforge-rollback.json",
    confirm_action: str | None = None,
    confirm_dependency: bool = False,
) -> dict:
    if not bucket or bucket not in allowed_buckets():
        raise ValueError("The bucket is not in SENTINELFORGE_REMEDIATION_BUCKETS.")
    bucket_arn = f"arn:aws:s3:::{bucket}"
    if apply and (
        confirm_account != expected_account
        or confirm_bucket != bucket
        or confirm_action != f"SET_DEFAULT_ENCRYPTION:{bucket}"
    ):
        raise ValueError(
            "Apply requires exact account, bucket, and "
            "SET_DEFAULT_ENCRYPTION:<bucket> confirmations."
        )

    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    sts = aws_session.client("sts", region_name=APPROVED_REGION)
    caller = sts.get_caller_identity()
    actual_account = caller["Account"]
    actor_arn = caller["Arn"]
    protected_by = _matches_protected(bucket_arn)
    if protected_by:
        audit = {
            "record_type": "remediation",
            "schema_version": "1.0",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": "s3-default-encryption",
            "resource": bucket_arn,
            "actor_arn": actor_arn,
            "account_id": (mask_account_id(actual_account) if published else actual_account),
            "region": APPROVED_REGION,
            "mode": "apply" if apply else "dry-run",
            "old_state": None,
            "new_state": None,
            "status": "refused-protected",
            "result": "BLOCKED",
            "matched_deny_list": protected_by,
        }
        _append_audit(audit_path, audit)
        raise ValueError(
            f"Refusing protected resource {bucket_arn}; matched deny-list {protected_by}"
        )
    if actual_account != expected_account:
        raise ValueError(f"Connected account {actual_account} does not match expected account.")
    s3 = aws_session.client("s3", region_name=APPROVED_REGION)
    location = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint")
    bucket_region = {"EU": "eu-west-1"}.get(location, location or APPROVED_REGION)
    if bucket_region != APPROVED_REGION:
        raise ValueError(
            f"Bucket region {bucket_region} is outside the approved region {APPROVED_REGION}."
        )
    audit = {
        "record_type": "remediation",
        "schema_version": "1.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": "s3-default-encryption",
        "resource": bucket_arn,
        "account_id": (mask_account_id(actual_account) if published else actual_account),
        "region": APPROVED_REGION,
        "bucket_region": bucket_region,
        "mode": "apply" if apply else "dry-run",
        "actor_arn": actor_arn,
    }

    try:
        try:
            current = s3.get_bucket_encryption(Bucket=bucket)
        except ClientError as error:
            code = error.response.get("Error", {}).get("Code")
            if code != "ServerSideEncryptionConfigurationNotFoundError":
                raise
            current = None

        try:
            s3.get_bucket_website(Bucket=bucket)
            in_use = {"bucket_website": True}
        except ClientError as error:
            if error.response.get("Error", {}).get("Code") not in (
                "NoSuchWebsiteConfiguration",
                "XNoSuchWebsiteConfiguration",
            ):
                raise
            in_use = {"bucket_website": False}

        audit["dependencies"] = in_use
        audit["old_state"] = current
        audit["new_state"] = current

        if in_use["bucket_website"] and not confirm_dependency:
            audit.update(
                status="refused-in-use-dependency",
                changed=False,
                result="BLOCKED",
            )
            _append_audit(audit_path, audit)
            raise ValueError(
                "Bucket serves a website; require --confirm-dependency before remediation."
            )

        if apply:
            rollback = {
                "schema_version": "1.0",
                "action": "s3-default-encryption",
                "resource": bucket_arn,
                "account_id": actual_account,
                "region": APPROVED_REGION,
                "old_state": current,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            Path(rollback_path).write_text(
                json.dumps(rollback, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )

        if current:
            audit.update(status="already-configured", changed=False)
        elif not apply:
            audit.update(status="planned", changed=False)
        else:
            s3.put_bucket_encryption(
                Bucket=bucket,
                ServerSideEncryptionConfiguration={
                    "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
                },
            )
            try:
                new_state = s3.get_bucket_encryption(Bucket=bucket)
            except ClientError as error:
                new_state = {"verification_error": error.response["Error"]["Code"]}
            audit.update(
                status="applied",
                changed=True,
                new_state=new_state,
                result="SUCCESS" if "Rules" in new_state else "VERIFICATION_ERROR",
            )
    except ClientError as error:
        audit.update(
            status="failed",
            changed=False,
            error_code=error.response.get("Error", {}).get("Code", "Unknown"),
        )
        _append_audit(audit_path, audit)
        raise

    _append_audit(audit_path, audit)
    return audit


def _append_audit(path: str | Path, record: dict) -> None:
    with Path(path).open("a", encoding="utf-8") as audit_file:
        audit_file.write(json.dumps(record, sort_keys=True) + "\n")


def rollback_s3_default_encryption(
    bucket: str,
    expected_account: str,
    confirm_account: str | None,
    confirm_bucket: str | None,
    confirm_action: str | None,
    rollback_path: str | Path,
    audit_path: str | Path = "sentinelforge-remediation.jsonl",
    session=None,
    published: bool = False,
) -> dict:
    rollback = json.loads(Path(rollback_path).read_text(encoding="utf-8"))
    if rollback.get("resource") != f"arn:aws:s3:::{bucket}":
        raise ValueError("Rollback file resource does not match the requested bucket.")
    if rollback.get("account_id") != expected_account:
        raise ValueError("Rollback file account does not match the requested account.")
    if bucket not in allowed_buckets():
        raise ValueError("The bucket is not in SENTINELFORGE_REMEDIATION_BUCKETS.")
    if (
        confirm_account != expected_account
        or confirm_bucket != bucket
        or confirm_action != f"ROLLBACK_DEFAULT_ENCRYPTION:{bucket}"
    ):
        raise ValueError(
            "Rollback requires exact account, bucket, and "
            "ROLLBACK_DEFAULT_ENCRYPTION:<bucket> confirmations."
        )

    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    caller = aws_session.client("sts", region_name=APPROVED_REGION).get_caller_identity()
    actual_account = caller["Account"]
    actor_arn = caller["Arn"]
    if actual_account != expected_account:
        raise ValueError(f"Connected account {actual_account} does not match expected account.")

    bucket_arn = f"arn:aws:s3:::{bucket}"
    protected_by = _matches_protected(bucket_arn)
    if protected_by:
        raise ValueError(f"Refusing protected rollback resource {bucket_arn}.")

    s3 = aws_session.client("s3", region_name=APPROVED_REGION)
    old_state = rollback.get("old_state")
    if old_state:
        s3.put_bucket_encryption(
            Bucket=bucket,
            ServerSideEncryptionConfiguration={
                "Rules": old_state["Rules"],
            },
        )
    else:
        s3.delete_bucket_encryption(Bucket=bucket)

    try:
        new_state = s3.get_bucket_encryption(Bucket=bucket)
    except ClientError as error:
        code = error.response.get("Error", {}).get("Code")
        if code == "ServerSideEncryptionConfigurationNotFoundError":
            new_state = None
        else:
            raise

    audit = {
        "record_type": "remediation",
        "schema_version": "1.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": "rollback-s3-default-encryption",
        "resource": bucket_arn,
        "actor_arn": actor_arn,
        "account_id": mask_account_id(actual_account) if published else actual_account,
        "region": APPROVED_REGION,
        "mode": "apply",
        "old_state": rollback.get("old_state"),
        "new_state": new_state,
        "status": "rolled-back",
        "result": "SUCCESS",
    }
    _append_audit(audit_path, audit)
    return audit


def remediate_s3_public_access_block(
    bucket: str,
    expected_account: str,
    confirm_account: str | None,
    confirm_action: str | None,
    apply: bool,
    session=None,
    audit_path: str | Path = "sentinelforge-remediation.jsonl",
    rollback_path: str | Path = "sentinelforge-rollback.json",
    published: bool = False,
) -> dict:
    if bucket not in allowed_buckets():
        raise ValueError("The bucket is not in SENTINELFORGE_REMEDIATION_BUCKETS.")
    resource = f"arn:aws:s3:::{bucket}"
    if apply and (
        confirm_account != expected_account
        or confirm_action != f"ENABLE_S3_PUBLIC_ACCESS_BLOCK:{bucket}"
    ):
        raise ValueError(
            "Apply requires exact account and public-access-block action confirmation."
        )
    if _matches_protected(resource):
        raise ValueError(f"Refusing protected resource {resource}.")

    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    if account_id != expected_account:
        raise ValueError("Connected account does not match expected account.")
    s3 = aws_session.client("s3", region_name=APPROVED_REGION)
    try:
        old_state = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except ClientError as error:
        if error.response["Error"]["Code"] != "NoSuchPublicAccessBlockConfiguration":
            raise
        old_state = None

    if apply:
        Path(rollback_path).write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "action": "enable-s3-public-access-block",
                    "resource": resource,
                    "account_id": account_id,
                    "old_state": old_state,
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        s3.put_public_access_block(
            Bucket=bucket,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        new_state = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
        status, result = "applied", "SUCCESS"
    else:
        new_state = old_state
        status, result = "planned", "PLANNED"

    return _record_audit(
        audit_path,
        action="enable-s3-public-access-block",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=old_state,
        new_state=new_state,
        status=status,
        result=result,
        published=published,
    )


def rollback_s3_public_access_block(
    bucket: str,
    expected_account: str,
    confirm_action: str,
    rollback_path: str | Path,
    session=None,
    audit_path: str | Path = "sentinelforge-remediation.jsonl",
    published: bool = False,
) -> dict:
    rollback = json.loads(Path(rollback_path).read_text(encoding="utf-8"))
    if rollback.get("resource") != f"arn:aws:s3:::{bucket}":
        raise ValueError("Rollback file resource does not match the bucket.")
    if confirm_action != f"ROLLBACK_S3_PUBLIC_ACCESS_BLOCK:{bucket}":
        raise ValueError("Rollback action confirmation is not exact.")
    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    s3 = aws_session.client("s3", region_name=APPROVED_REGION)
    old_state = rollback.get("old_state")
    if old_state:
        s3.put_public_access_block(
            Bucket=bucket,
            PublicAccessBlockConfiguration=old_state,
        )
        new_state = old_state
    else:
        s3.delete_public_access_block(Bucket=bucket)
        new_state = None
    return _record_audit(
        audit_path,
        action="rollback-s3-public-access-block",
        resource=f"arn:aws:s3:::{bucket}",
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=old_state,
        new_state=new_state,
        status="rolled-back",
        result="SUCCESS",
        published=published,
    )


def remediate_s3_versioning(
    bucket: str,
    expected_account: str,
    confirm_account: str | None,
    confirm_action: str | None,
    apply: bool,
    session=None,
    audit_path: str | Path = "sentinelforge-remediation.jsonl",
    rollback_path: str | Path = "sentinelforge-rollback.json",
    published: bool = False,
) -> dict:
    if bucket not in allowed_buckets():
        raise ValueError("The bucket is not in SENTINELFORGE_REMEDIATION_BUCKETS.")
    resource = f"arn:aws:s3:::{bucket}"
    if apply and (
        confirm_account != expected_account or confirm_action != f"ENABLE_S3_VERSIONING:{bucket}"
    ):
        raise ValueError("Apply requires exact account and versioning action confirmation.")
    if _matches_protected(resource):
        raise ValueError(f"Refusing protected resource {resource}.")

    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    s3 = aws_session.client("s3", region_name=APPROVED_REGION)
    old_state = s3.get_bucket_versioning(Bucket=bucket)
    if apply:
        Path(rollback_path).write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "action": "enable-s3-versioning",
                    "resource": resource,
                    "account_id": account_id,
                    "old_state": old_state,
                    "rollback_note": (
                        "Suspend versioning; AWS cannot fully remove it after enabling."
                    ),
                },
                indent=2,
                sort_keys=True,
                default=str,
            )
            + "\n",
            encoding="utf-8",
        )
        s3.put_bucket_versioning(
            Bucket=bucket,
            VersioningConfiguration={"Status": "Enabled"},
        )
        new_state = s3.get_bucket_versioning(Bucket=bucket)
        status, result = "applied", "SUCCESS"
    else:
        new_state = old_state
        status, result = "planned", "PLANNED"
    return _record_audit(
        audit_path,
        action="enable-s3-versioning",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=old_state,
        new_state=new_state,
        status=status,
        result=result,
        published=published,
        extra={"rollback_note": "Suspend versioning; AWS cannot fully remove it."},
    )


def remediate_security_group_ssh_rdp(
    security_group_id: str,
    port: int,
    expected_account: str,
    confirm_account: str | None,
    confirm_action: str | None,
    apply: bool,
    session=None,
    audit_path: str | Path = "sentinelforge-remediation.jsonl",
    rollback_path: str | Path = "sentinelforge-rollback.json",
    published: bool = False,
) -> dict:
    if port not in (22, 3389):
        raise ValueError("Only SSH 22 or RDP 3389 remediation is allowed.")
    resource = (
        f"arn:aws:ec2:{APPROVED_REGION}:{expected_account}:security-group/{security_group_id}"
    )
    if _matches_protected(resource):
        raise ValueError(f"Refusing protected security group {resource}.")
    if apply and (
        confirm_account != expected_account
        or confirm_action != f"REVOKE_PUBLIC_{port}:{security_group_id}"
    ):
        raise ValueError("Apply requires exact account and security-group rule confirmation.")

    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    ec2 = aws_session.client("ec2", region_name=APPROVED_REGION)
    response = ec2.describe_security_groups(GroupIds=[security_group_id])
    group = response["SecurityGroups"][0]
    rules = [
        permission
        for permission in group.get("IpPermissions", [])
        if permission.get("FromPort") == port
        and permission.get("ToPort") == port
        and any(item.get("CidrIp") == "0.0.0.0/0" for item in permission.get("IpRanges", []))
    ]
    if apply:
        rollback = {
            "schema_version": "1.0",
            "action": f"revoke-public-{port}",
            "resource": resource,
            "account_id": account_id,
            "old_state": {"rules": rules},
        }
        Path(rollback_path).write_text(
            json.dumps(rollback, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        for rule in rules:
            ec2.revoke_security_group_ingress(
                GroupId=security_group_id,
                IpPermissions=[rule],
            )
    new_state = ec2.describe_security_groups(GroupIds=[security_group_id])
    return _record_audit(
        audit_path,
        action=f"revoke-public-{port}",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state={"rules": rules},
        new_state=new_state,
        status="applied" if apply else "planned",
        result="SUCCESS" if apply else "PLANNED",
        published=published,
    )


def remediate_iam_password_policy(
    expected_account: str,
    confirm_account: str | None,
    confirm_action: str | None,
    apply: bool,
    policy_path: str | Path = "config/iam-password-policy.json",
    session=None,
    audit_path: str | Path = "sentinelforge-remediation.jsonl",
    rollback_path: str | Path = "sentinelforge-rollback.json",
    published: bool = False,
) -> dict:
    resource = f"arn:aws:iam::{expected_account}:account-password-policy"
    if apply and (
        confirm_account != expected_account or confirm_action != "APPLY_IAM_PASSWORD_POLICY"
    ):
        raise ValueError("Apply requires exact account and password-policy action confirmation.")
    policy = json.loads(Path(policy_path).read_text(encoding="utf-8"))
    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    iam = aws_session.client("iam", region_name=APPROVED_REGION)
    try:
        old_state = iam.get_account_password_policy()["PasswordPolicy"]
    except ClientError as error:
        if error.response["Error"]["Code"] == "NoSuchEntity":
            old_state = None
        else:
            raise
    if apply:
        Path(rollback_path).write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "action": "apply-iam-password-policy",
                    "resource": resource,
                    "account_id": account_id,
                    "old_state": old_state,
                },
                indent=2,
                sort_keys=True,
                default=str,
            )
            + "\n",
            encoding="utf-8",
        )
        iam.update_account_password_policy(**policy)
        new_state = iam.get_account_password_policy()["PasswordPolicy"]
        status, result = "applied", "SUCCESS"
    else:
        new_state = old_state
        status, result = "planned", "PLANNED"
    return _record_audit(
        audit_path,
        action="apply-iam-password-policy",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=old_state,
        new_state=new_state,
        status=status,
        result=result,
        published=published,
    )


def remediate_unused_access_key(
    access_key_id: str,
    user_name: str,
    expected_account: str,
    confirm_account: str | None,
    confirm_action: str | None,
    apply: bool,
    session=None,
    audit_path: str | Path = "sentinelforge-remediation.jsonl",
    rollback_path: str | Path = "sentinelforge-rollback.json",
    published: bool = False,
) -> dict:
    resource = f"arn:aws:iam::{expected_account}:access-key/{access_key_id}"
    if apply and (
        confirm_account != expected_account
        or confirm_action != f"DEACTIVATE_ACCESS_KEY:{access_key_id}"
    ):
        raise ValueError("Apply requires exact account and access-key action confirmation.")
    if _matches_protected(resource):
        raise ValueError(f"Refusing protected resource {resource}.")

    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    iam = aws_session.client("iam", region_name=APPROVED_REGION)
    metadata = iam.list_access_keys(UserName=user_name)["AccessKeyMetadata"]
    old_state = next(
        (item for item in metadata if item["AccessKeyId"] == access_key_id),
        None,
    )
    if old_state is None:
        raise ValueError("Access key not found for the named IAM user.")
    if apply:
        Path(rollback_path).write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "action": "deactivate-access-key",
                    "resource": resource,
                    "account_id": account_id,
                    "old_state": {"Status": old_state["Status"]},
                },
                indent=2,
                sort_keys=True,
                default=str,
            )
            + "\n",
            encoding="utf-8",
        )
        iam.update_access_key(
            UserName=user_name,
            AccessKeyId=access_key_id,
            Status="Inactive",
        )
        new_state = {"Status": "Inactive"}
        status, result = "applied", "SUCCESS"
    else:
        new_state = old_state
        status, result = "planned", "PLANNED"
    return _record_audit(
        audit_path,
        action="deactivate-access-key",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=old_state,
        new_state=new_state,
        status=status,
        result=result,
        published=published,
    )


def rollback_access_key(
    access_key_id: str,
    user_name: str,
    expected_account: str,
    confirm_action: str,
    rollback_path: str | Path,
    session=None,
    audit_path: str | Path = "sentinelforge-remediation.jsonl",
    published: bool = False,
) -> dict:
    if confirm_action != f"REACTIVATE_ACCESS_KEY:{access_key_id}":
        raise ValueError("Rollback action confirmation is not exact.")
    rollback = json.loads(Path(rollback_path).read_text(encoding="utf-8"))
    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    iam = aws_session.client("iam", region_name=APPROVED_REGION)
    iam.update_access_key(
        UserName=user_name,
        AccessKeyId=access_key_id,
        Status="Active",
    )
    new_state = {"Status": "Active"}
    return _record_audit(
        audit_path,
        action="reactivate-access-key",
        resource=rollback["resource"],
        account_id=account_id,
        actor_arn=actor_arn,
        old_state={"Status": "Inactive"},
        new_state=new_state,
        status="rolled-back",
        result="SUCCESS",
        published=published,
    )


def remediate_ebs_default_encryption(
    expected_account: str,
    confirm_account: str | None,
    confirm_action: str | None,
    apply: bool,
    session=None,
    audit_path: str | Path = "sentinelforge-remediation.jsonl",
    rollback_path: str | Path = "sentinelforge-rollback.json",
    published: bool = False,
) -> dict:
    resource = f"arn:aws:ec2:{APPROVED_REGION}:{expected_account}:ebs-default-encryption"
    if apply and (
        confirm_account != expected_account
        or confirm_action != f"ENABLE_EBS_DEFAULT_ENCRYPTION:{APPROVED_REGION}"
    ):
        raise ValueError("Apply requires exact account and region action confirmation.")
    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    ec2 = aws_session.client("ec2", region_name=APPROVED_REGION)
    old_state = ec2.get_ebs_encryption_by_default()
    if apply:
        Path(rollback_path).write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "action": "enable-ebs-default-encryption",
                    "resource": resource,
                    "account_id": account_id,
                    "old_state": old_state,
                    "warning": "Account-wide per-region setting.",
                },
                indent=2,
                sort_keys=True,
                default=str,
            )
            + "\n",
            encoding="utf-8",
        )
        ec2.enable_ebs_encryption_by_default()
        new_state = ec2.get_ebs_encryption_by_default()
        status, result = "applied", "SUCCESS"
    else:
        new_state = old_state
        status, result = "planned", "PLANNED"
    return _record_audit(
        audit_path,
        action="enable-ebs-default-encryption",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=old_state,
        new_state=new_state,
        status=status,
        result=result,
        published=published,
        extra={"warning": "Account-wide setting; it does not encrypt existing volumes."},
    )


def rollback_ebs_default_encryption(
    expected_account: str,
    confirm_account: str | None,
    confirm_action: str | None,
    rollback_path: str | Path,
    session=None,
    audit_path: str | Path = "sentinelforge-remediation.jsonl",
    published: bool = False,
) -> dict:
    if (
        confirm_account != expected_account
        or confirm_action != f"DISABLE_EBS_DEFAULT_ENCRYPTION:{APPROVED_REGION}"
    ):
        raise ValueError("Rollback requires exact account and region action confirmation.")
    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    ec2 = aws_session.client("ec2", region_name=APPROVED_REGION)
    ec2.disable_ebs_encryption_by_default()
    new_state = ec2.get_ebs_encryption_by_default()
    resource = f"arn:aws:ec2:{APPROVED_REGION}:{expected_account}:ebs-default-encryption"
    return _record_audit(
        audit_path,
        action="disable-ebs-default-encryption",
        resource=resource,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state={"EbsEncryptionByDefault": True},
        new_state=new_state,
        status="rolled-back",
        result="SUCCESS",
        published=published,
    )


def remediate_cloudtrail_logging(
    trail_arn: str,
    expected_account: str,
    confirm_account: str | None,
    confirm_action: str | None,
    apply: bool,
    fixture_allowlist: str | None = None,
    session=None,
    audit_path: str | Path = "sentinelforge-remediation.jsonl",
    rollback_path: str | Path = "sentinelforge-rollback.json",
    published: bool = False,
) -> dict:
    allowed = {
        item.strip()
        for item in (
            fixture_allowlist or os.environ.get("SENTINELFORGE_CLOUDTRAIL_FIXTURE_ARNS", "")
        ).split(",")
        if item.strip()
    }
    if trail_arn not in allowed:
        raise ValueError("CloudTrail remediation requires an explicit approved fixture ARN.")
    if apply and (
        confirm_account != expected_account
        or confirm_action != f"START_CLOUDTRAIL_LOGGING:{trail_arn}"
    ):
        raise ValueError("Apply requires exact account and trail action confirmation.")

    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    cloudtrail = aws_session.client("cloudtrail", region_name=APPROVED_REGION)
    old_state = cloudtrail.get_trail_status(Name=trail_arn)
    if apply:
        Path(rollback_path).write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "action": "start-cloudtrail-logging",
                    "resource": trail_arn,
                    "account_id": account_id,
                    "old_state": old_state,
                },
                indent=2,
                sort_keys=True,
                default=str,
            )
            + "\n",
            encoding="utf-8",
        )
        cloudtrail.start_logging(Name=trail_arn)
        new_state = cloudtrail.get_trail_status(Name=trail_arn)
        status, result = "applied", "SUCCESS"
    else:
        new_state = old_state
        status, result = "planned", "PLANNED"
    return _record_audit(
        audit_path,
        action="start-cloudtrail-logging",
        resource=trail_arn,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=old_state,
        new_state=new_state,
        status=status,
        result=result,
        published=published,
        extra={"fixture_only": True},
    )


def rollback_cloudtrail_logging(
    trail_arn: str,
    expected_account: str,
    confirm_action: str,
    fixture_allowlist: str | None,
    session=None,
    audit_path: str | Path = "sentinelforge-remediation.jsonl",
    published: bool = False,
) -> dict:
    allowed = {
        item.strip()
        for item in (
            fixture_allowlist or os.environ.get("SENTINELFORGE_CLOUDTRAIL_FIXTURE_ARNS", "")
        ).split(",")
        if item.strip()
    }
    if trail_arn not in allowed:
        raise ValueError("CloudTrail rollback requires an explicit approved fixture ARN.")
    if confirm_action != f"STOP_CLOUDTRAIL_LOGGING:{trail_arn}":
        raise ValueError("Rollback action confirmation is not exact.")
    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    cloudtrail = aws_session.client("cloudtrail", region_name=APPROVED_REGION)
    cloudtrail.stop_logging(Name=trail_arn)
    new_state = cloudtrail.get_trail_status(Name=trail_arn)
    return _record_audit(
        audit_path,
        action="stop-cloudtrail-logging",
        resource=trail_arn,
        account_id=account_id,
        actor_arn=actor_arn,
        old_state={"IsLogging": True},
        new_state=new_state,
        status="rolled-back",
        result="SUCCESS",
        published=published,
        extra={"fixture_only": True},
    )


def rollback_iam_password_policy(
    expected_account: str,
    confirm_action: str,
    rollback_path: str | Path,
    session=None,
    audit_path: str | Path = "sentinelforge-remediation.jsonl",
    published: bool = False,
) -> dict:
    if confirm_action != "RESTORE_IAM_PASSWORD_POLICY":
        raise ValueError("Rollback action confirmation is not exact.")
    rollback = json.loads(Path(rollback_path).read_text(encoding="utf-8"))
    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    iam = aws_session.client("iam", region_name=APPROVED_REGION)
    old_state = rollback.get("old_state")
    if old_state:
        iam.update_account_password_policy(**old_state)
    else:
        iam.delete_account_password_policy()
    try:
        new_state = iam.get_account_password_policy()["PasswordPolicy"]
    except ClientError as error:
        if error.response["Error"]["Code"] == "NoSuchEntity":
            new_state = None
        else:
            raise
    return _record_audit(
        audit_path,
        action="restore-iam-password-policy",
        resource=f"arn:aws:iam::{expected_account}:account-password-policy",
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=rollback.get("old_state"),
        new_state=new_state,
        status="rolled-back",
        result="SUCCESS",
        published=published,
    )


def rollback_s3_versioning(
    bucket: str,
    expected_account: str,
    confirm_action: str,
    rollback_path: str | Path,
    session=None,
    audit_path: str | Path = "sentinelforge-remediation.jsonl",
    published: bool = False,
) -> dict:
    if confirm_action != f"SUSPEND_S3_VERSIONING:{bucket}":
        raise ValueError("Rollback action confirmation is not exact.")
    rollback = json.loads(Path(rollback_path).read_text(encoding="utf-8"))
    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    s3 = aws_session.client("s3", region_name=APPROVED_REGION)
    s3.put_bucket_versioning(
        Bucket=bucket,
        VersioningConfiguration={"Status": "Suspended"},
    )
    new_state = s3.get_bucket_versioning(Bucket=bucket)
    return _record_audit(
        audit_path,
        action="suspend-s3-versioning",
        resource=rollback["resource"],
        account_id=account_id,
        actor_arn=actor_arn,
        old_state=rollback.get("old_state"),
        new_state=new_state,
        status="rolled-back",
        result="SUCCESS",
        published=published,
        extra={"rollback_note": "Versioning was suspended; historical versions remain."},
    )


def rollback_security_group_rule(
    security_group_id: str,
    port: int,
    expected_account: str,
    confirm_action: str,
    rollback_path: str | Path,
    session=None,
    audit_path: str | Path = "sentinelforge-remediation.jsonl",
    published: bool = False,
) -> dict:
    if port not in (22, 3389):
        raise ValueError("Only SSH 22 or RDP 3389 rollback is allowed.")
    if confirm_action != f"AUTHORIZE_PUBLIC_{port}:{security_group_id}":
        raise ValueError("Rollback action confirmation is not exact.")
    rollback = json.loads(Path(rollback_path).read_text(encoding="utf-8"))
    aws_session = session or boto3.Session(region_name=APPROVED_REGION)
    account_id, actor_arn = _actor(aws_session, published)
    ec2 = aws_session.client("ec2", region_name=APPROVED_REGION)
    for rule in rollback["old_state"]["rules"]:
        ec2.authorize_security_group_ingress(
            GroupId=security_group_id,
            IpPermissions=[rule],
        )
    new_state = ec2.describe_security_groups(GroupIds=[security_group_id])
    return _record_audit(
        audit_path,
        action=f"authorize-public-{port}",
        resource=rollback["resource"],
        account_id=account_id,
        actor_arn=actor_arn,
        old_state={"rules": []},
        new_state=new_state,
        status="rolled-back",
        result="SUCCESS",
        published=published,
    )
