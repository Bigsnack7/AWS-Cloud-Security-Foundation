from datetime import datetime, timezone
from pathlib import Path
from time import monotonic
from typing import Any

import boto3
import yaml
from botocore.exceptions import ClientError

from sentinelforge.aws_readonly import ReadOnlyAWSClient
from sentinelforge.checks.base import CheckContext
from sentinelforge.checks.registry import build_check_registry
from sentinelforge.models import Finding
from sentinelforge.scoring import calculate_risk

APPROVED_REGION = "us-east-1"


def _permission_error(error: ClientError) -> tuple[str, str]:
    code = error.response.get("Error", {}).get("Code", "Unknown")
    message = error.response.get("Error", {}).get("Message", str(error))
    return code, message


def scan_account(session: Any | None = None, region: str = APPROVED_REGION) -> dict:
    if region != APPROVED_REGION:
        raise ValueError(f"SentinelForge is locked to {APPROVED_REGION}; got {region}.")

    started_at = datetime.now(timezone.utc)
    started_clock = monotonic()
    aws_session = session or boto3.Session(region_name=region)
    identity = ReadOnlyAWSClient(
        aws_session.client("sts", region_name=region), "sts"
    ).get_caller_identity()
    account_id = identity["Account"]
    findings: list[Finding] = []
    check_results: list[dict[str, object]] = []
    clients = {
        "sts": ReadOnlyAWSClient(aws_session.client("sts", region_name=region), "sts"),
        "s3": ReadOnlyAWSClient(aws_session.client("s3", region_name=region), "s3"),
        "s3control": ReadOnlyAWSClient(
            aws_session.client("s3control", region_name=region), "s3control"
        ),
        "ec2": ReadOnlyAWSClient(aws_session.client("ec2", region_name=region), "ec2"),
        "cloudtrail": ReadOnlyAWSClient(
            aws_session.client("cloudtrail", region_name=region), "cloudtrail"
        ),
        "iam": ReadOnlyAWSClient(aws_session.client("iam", region_name=region), "iam"),
    }
    context = CheckContext(
        account_id=account_id,
        region=region,
        scan_timestamp=started_at.isoformat(),
        session=aws_session,
        clients=clients,
    )
    cis_mapping = yaml.safe_load(Path("config/cis-mapping.yaml").read_text(encoding="utf-8"))[
        "mappings"
    ]

    for check_name, check in build_check_registry().items():
        try:
            service_findings = check.run(context)
            findings.extend(service_findings)
            check_results.append(
                {
                    "check": check_name,
                    "status": "PASSED",
                    "findings": len(service_findings),
                    "required_permissions": list(check.required_permissions),
                }
            )
        except ClientError as error:
            code, message = _permission_error(error)
            check_results.append(
                {
                    "check": check_name,
                    "status": "ERROR",
                    "error_code": code,
                    "error": message,
                    "required_permissions": list(check.required_permissions),
                }
            )
        except Exception as error:
            check_results.append(
                {
                    "check": check_name,
                    "status": "ERROR",
                    "error_code": type(error).__name__,
                    "error": str(error),
                    "required_permissions": list(check.required_permissions),
                }
            )

    finding_records = []
    for item in findings:
        record = item.to_dict()
        record.update(
            {
                "account_id": account_id,
                "region": region,
                "scan_timestamp": started_at.isoformat(),
                "status": "FINDING",
                "cis_control": cis_mapping.get(item.check_id),
                "disposition": "FINDING",
            }
        )
        finding_records.append(record)

    return {
        "schema_version": "1.0",
        "tool": "AWS SentinelForge",
        "scan": {
            "account_id": account_id,
            "region": region,
            "started_at": started_at.isoformat(),
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "duration_seconds": round(monotonic() - started_clock, 3),
            "scope": [
                "S3 account and bucket controls",
                "EC2 in us-east-1",
                "CloudTrail in us-east-1",
                "IAM account password and active access-key posture",
            ],
            "read_only": True,
        },
        "risk": calculate_risk(findings),
        "check_results": check_results,
        "findings": finding_records,
    }
