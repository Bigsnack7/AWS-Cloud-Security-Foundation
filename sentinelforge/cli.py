import argparse
import json
import sys

from botocore.exceptions import BotoCoreError, ClientError

from sentinelforge.exceptions import apply_exceptions
from sentinelforge.models import Finding
from sentinelforge.remediator import (
    remediate_cloudtrail_logging,
    remediate_ebs_default_encryption,
    remediate_iam_password_policy,
    remediate_s3_default_encryption,
    remediate_s3_public_access_block,
    remediate_s3_versioning,
    remediate_security_group_ssh_rdp,
    remediate_unused_access_key,
    rollback_s3_default_encryption,
)
from sentinelforge.reporting import write_json, write_jsonl
from sentinelforge.scanner import APPROVED_REGION, scan_account
from sentinelforge.scoring import evaluate_gate


def _scan_command(args: argparse.Namespace) -> int:
    report = scan_account(region=args.region)
    apply_exceptions(report, args.exceptions)
    print(json.dumps({"risk": report["risk"], "findings": len(report["findings"])}))
    findings = [
        Finding(
            check_id=item["check_id"],
            service=item["service"],
            resource_id=item["resource_id"],
            severity=item["severity"],
            title=item["title"],
            description=item["description"],
            remediation=item["remediation"],
            evidence=item["evidence"],
        )
        for item in report["findings"]
        if item["disposition"] != "ACCEPTED_EXCEPTION"
    ]
    gate = evaluate_gate(findings)
    violations = report.get("exceptions", {}).get("violations", [])
    errors = [item for item in report.get("check_results", []) if item["status"] == "ERROR"]
    if violations or errors:
        gate["result"] = "FAIL"
    gate["malformed_or_expired_exceptions"] = violations
    gate["permission_or_api_errors"] = errors
    report["gate"] = gate
    write_json(report, args.json_out, published=args.published)
    write_jsonl(report, args.jsonl_out, published=args.published)
    if gate["result"] == "FAIL":
        return 1
    if gate["result"] == "WARN":
        return 0
    return 0


def _remediate_command(args: argparse.Namespace) -> int:
    result = remediate_s3_default_encryption(
        bucket=args.bucket,
        expected_account=args.expected_account,
        confirm_account=args.confirm_account,
        confirm_bucket=args.confirm_bucket,
        apply=args.apply,
        audit_path=args.audit_out,
        published=args.published,
        rollback_path=args.rollback_out,
        confirm_action=args.confirm_action,
        confirm_dependency=args.confirm_dependency,
    )
    print(json.dumps(result, sort_keys=True))
    return 0


def _rollback_command(args: argparse.Namespace) -> int:
    result = rollback_s3_default_encryption(
        bucket=args.bucket,
        expected_account=args.expected_account,
        confirm_account=args.confirm_account,
        confirm_bucket=args.confirm_bucket,
        confirm_action=args.confirm_action,
        rollback_path=args.rollback_file,
        audit_path=args.audit_out,
        published=args.published,
    )
    print(json.dumps(result, sort_keys=True))
    return 0


def _apply_action_command(args: argparse.Namespace) -> int:
    apply = args.apply
    common = {
        "expected_account": args.expected_account,
        "confirm_account": args.confirm_account,
        "apply": apply,
        "audit_path": args.audit_out,
        "rollback_path": args.rollback_out,
        "published": args.published,
    }
    if args.action == "enable-s3-public-access-block":
        result = remediate_s3_public_access_block(
            bucket=args.resource,
            confirm_action=args.confirm_action,
            **common,
        )
    elif args.action == "enable-s3-versioning":
        result = remediate_s3_versioning(
            bucket=args.resource,
            confirm_action=args.confirm_action,
            **common,
        )
    elif args.action == "revoke-public-security-group":
        result = remediate_security_group_ssh_rdp(
            security_group_id=args.resource,
            port=args.port,
            confirm_action=args.confirm_action,
            **common,
        )
    elif args.action == "apply-iam-password-policy":
        result = remediate_iam_password_policy(
            confirm_action=args.confirm_action,
            policy_path=args.policy_file,
            **common,
        )
    elif args.action == "deactivate-unused-access-key":
        result = remediate_unused_access_key(
            access_key_id=args.resource,
            user_name=args.user_name,
            confirm_action=args.confirm_action,
            **common,
        )
    elif args.action == "enable-ebs-default-encryption":
        result = remediate_ebs_default_encryption(
            confirm_action=args.confirm_action,
            **common,
        )
    elif args.action == "start-cloudtrail-logging":
        result = remediate_cloudtrail_logging(
            trail_arn=args.resource,
            confirm_action=args.confirm_action,
            fixture_allowlist=args.fixture_allowlist,
            **common,
        )
    else:
        raise ValueError(f"Unknown remediation action: {args.action}")
    print(json.dumps(result, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinelforge")
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser("scan", help="Run the read-only AWS posture scan.")
    scan.add_argument("--region", default=APPROVED_REGION)
    scan.add_argument(
        "--fail-on",
        default=None,
        help="Deprecated; severity gating is imported only from config/severity-policy.yaml.",
    )
    scan.add_argument("--json-out", default="sentinelforge-report.json")
    scan.add_argument("--jsonl-out", default="sentinelforge-audit.jsonl")
    scan.add_argument(
        "--exceptions",
        default="config/exceptions.yaml",
        help="JSON finding-exception policy.",
    )
    scan.add_argument(
        "--published",
        action="store_true",
        help="Mask the account ID for CI artifacts and public reports.",
    )
    scan.set_defaults(handler=_scan_command)

    remediate = commands.add_parser(
        "remediate", help="Apply one explicitly guarded S3 default-encryption fix."
    )
    remediate.add_argument("check_id", choices=("s3-default-encryption",))
    remediate.add_argument("--bucket", required=True)
    remediate.add_argument("--expected-account", required=True)
    remediate.add_argument("--confirm-account")
    remediate.add_argument("--confirm-bucket")
    remediate.add_argument(
        "--apply", action="store_true", help="Perform the AWS change; default is dry-run."
    )
    remediate.add_argument("--audit-out", default="sentinelforge-remediation.jsonl")
    remediate.add_argument(
        "--published",
        action="store_true",
        help="Mask the account ID in the remediation audit artifact.",
    )
    remediate.add_argument("--confirm-action")
    remediate.add_argument(
        "--confirm-dependency",
        action="store_true",
        help="Explicitly confirm remediation of a bucket with in-use website dependencies.",
    )
    remediate.add_argument(
        "--rollback-out",
        default="sentinelforge-rollback.json",
        help="Write the pre-change state for a future rollback.",
    )
    remediate.set_defaults(handler=_remediate_command)

    rollback = commands.add_parser(
        "rollback",
        help="Restore the state captured before an S3 default-encryption remediation.",
    )
    rollback.add_argument("check_id", choices=("s3-default-encryption",))
    rollback.add_argument("--bucket", required=True)
    rollback.add_argument("--expected-account", required=True)
    rollback.add_argument("--confirm-account")
    rollback.add_argument("--confirm-bucket")
    rollback.add_argument("--confirm-action")
    rollback.add_argument("--rollback-file", required=True)
    rollback.add_argument("--audit-out", default="sentinelforge-remediation.jsonl")
    rollback.add_argument("--published", action="store_true")
    rollback.set_defaults(handler=_rollback_command)

    action = commands.add_parser(
        "apply-action",
        help="Apply one reversible SentinelForge remediation.",
    )
    action.add_argument(
        "action",
        choices=(
            "enable-s3-public-access-block",
            "enable-s3-versioning",
            "revoke-public-security-group",
            "apply-iam-password-policy",
            "deactivate-unused-access-key",
            "enable-ebs-default-encryption",
            "start-cloudtrail-logging",
        ),
    )
    action.add_argument("--resource")
    action.add_argument("--port", type=int)
    action.add_argument("--user-name")
    action.add_argument("--policy-file", default="config/iam-password-policy.json")
    action.add_argument("--fixture-allowlist")
    action.add_argument("--expected-account", required=True)
    action.add_argument("--confirm-account")
    action.add_argument("--confirm-action")
    action.add_argument("--apply", action="store_true")
    action.add_argument("--audit-out", default="sentinelforge-remediation.jsonl")
    action.add_argument("--rollback-out", default="sentinelforge-rollback.json")
    action.add_argument("--published", action="store_true")
    action.set_defaults(handler=_apply_action_command)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.handler(args)
    except (BotoCoreError, ClientError, ValueError) as error:
        print(f"SentinelForge error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
