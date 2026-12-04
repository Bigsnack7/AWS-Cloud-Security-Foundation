from datetime import datetime, timezone

from botocore.exceptions import ClientError

from sentinelforge.models import Finding


def scan_iam(client) -> list[Finding]:
    findings: list[Finding] = []

    try:
        report = client.generate_credential_report()
        if report.get("State") in ("COMPLETE", "INPROGRESS"):
            client.get_credential_report()
            findings.append(
                Finding(
                    check_id="iam-credential-report",
                    service="iam",
                    resource_id="aws-account",
                    severity="INFORMATIONAL",
                    title="IAM credential report generated",
                    description="Credential report was available for risk review.",
                    remediation="Use the report to review unused users and keys.",
                    evidence={"state": report.get("State")},
                )
            )
    except AttributeError:
        pass
    except ClientError:
        raise

    try:
        local_policies = client.list_policies(Scope="Local", OnlyAttached=False)
    except AttributeError:
        local_policies = {"Policies": []}
    except ClientError:
        raise

    for policy in local_policies.get("Policies", []):
        policy_arn = policy["Arn"]
        try:
            default_version = client.get_policy(PolicyArn=policy_arn)["Policy"]["DefaultVersionId"]
            document = client.get_policy_version(
                PolicyArn=policy_arn,
                VersionId=default_version,
            )["PolicyVersion"]["Document"]
        except AttributeError:
            continue
        except ClientError:
            raise
        statements = document.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        wildcard = any(
            statement.get("Effect") == "Allow"
            and (
                "*" in statement.get("Action", [])
                if isinstance(statement.get("Action"), list)
                else statement.get("Action") == "*"
            )
            for statement in statements
        )
        if wildcard:
            findings.append(
                Finding(
                    check_id="iam-wildcard-policy",
                    service="iam",
                    resource_id=policy_arn,
                    severity="HIGH",
                    title="Customer-managed IAM policy allows wildcard actions",
                    description="A local policy grants an Allow for the wildcard Action '*'.",
                    remediation="Replace wildcard actions with least-privilege service actions.",
                    evidence={"default_version": default_version},
                )
            )
        for statement in statements:
            if (
                statement.get("Effect") == "Allow"
                and (
                    "*" in statement.get("Action", [])
                    if isinstance(statement.get("Action"), list)
                    else statement.get("Action") == "*"
                )
                and statement.get("Resource") == "*"
            ):
                findings.append(
                    Finding(
                        check_id="iam-admin-access",
                        service="iam",
                        resource_id=policy_arn,
                        severity="CRITICAL",
                        title="IAM policy grants unrestricted admin access",
                        description="The policy allows Action '*' on Resource '*'.",
                        remediation=(
                            "Create narrowly scoped actions and resources; remove wildcard access."
                        ),
                        evidence={"default_version": default_version},
                    )
                )
                break

    try:
        policy = client.get_account_password_policy()["PasswordPolicy"]
    except ClientError as error:
        code = error.response.get("Error", {}).get("Code")
        if code == "NoSuchEntity":
            policy = {}
        else:
            raise

    weak = []
    if policy:
        minimum = policy.get("MinimumPasswordLength", 0)
        if minimum < 14:
            weak.append("minimum_length")
        if not policy.get("RequireSymbols"):
            weak.append("require_symbols")
        if not policy.get("RequireNumbers"):
            weak.append("require_numbers")
        if not policy.get("RequireUppercaseCharacters"):
            weak.append("require_uppercase")
        if not policy.get("RequireLowercaseCharacters"):
            weak.append("require_lowercase")
    else:
        weak = [
            "password_policy_missing",
            "minimum_length",
            "require_symbols",
            "require_numbers",
            "require_uppercase",
            "require_lowercase",
        ]

    if weak:
        findings.append(
            Finding(
                check_id="iam-weak-password-policy",
                service="iam",
                resource_id="aws-account",
                severity="HIGH",
                title="IAM account password policy is weak or missing",
                description="The account password policy does not meet the baseline.",
                remediation="Apply the repository password-policy baseline.",
                evidence={"weak_controls": weak},
            )
        )

    paginator = client.get_paginator("list_users")
    for page in paginator.paginate():
        for user in page.get("Users", []):
            user_name = user["UserName"]
            try:
                access_keys = client.list_access_keys(UserName=user_name)["AccessKeyMetadata"]
            except ClientError:
                raise
            for key in access_keys:
                if key.get("Status") != "Active":
                    continue
                last_used = client.get_access_key_last_used(AccessKeyId=key["AccessKeyId"]).get(
                    "AccessKeyLastUsed", {}
                )
                last_used_date = last_used.get("LastUsedDate")
                if last_used_date is not None:
                    if hasattr(last_used_date, "tzinfo") and last_used_date.tzinfo is None:
                        last_used_date = last_used_date.replace(tzinfo=timezone.utc)
                    unused_days = (datetime.now(timezone.utc) - last_used_date).days
                    is_unused = unused_days >= 90
                else:
                    create_date = key.get("CreateDate")
                    if create_date is None:
                        is_unused = False
                    else:
                        if hasattr(create_date, "tzinfo") and create_date.tzinfo is None:
                            create_date = create_date.replace(tzinfo=timezone.utc)
                        is_unused = (datetime.now(timezone.utc) - create_date).days >= 90
                if not is_unused:
                    continue
                findings.append(
                    Finding(
                        check_id="iam-unused-access-key",
                        service="iam",
                        resource_id=key["AccessKeyId"],
                        severity="MEDIUM",
                        title="IAM access key may be unused",
                        description=(
                            "The access key is active. Use case requires live use-date "
                            "review before deactivation."
                        ),
                        remediation="Deactivate the reviewed unused key; do not delete it.",
                        evidence={
                            "user_name": user_name,
                            "status": key["Status"],
                            "create_date": str(key.get("CreateDate", "")),
                        },
                    )
                )
    return findings
