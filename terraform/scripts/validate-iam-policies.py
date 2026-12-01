import argparse
import json
import subprocess
import sys
from pathlib import Path


READ_ONLY_WILDCARD_VERBS = ("Describe", "Get", "List")
MANAGED_POLICY_MAX_SIZE = 6144
INLINE_ROLE_POLICIES_MAX_SIZE = 10240


def _planned_resources(module: dict) -> list[dict]:
    resources = list(module.get("resources", []))
    for child in module.get("child_modules", []):
        resources.extend(_planned_resources(child))
    return resources


def _policy_documents(plan: dict) -> list[tuple[str, dict, str, str | None]]:
    root_module = plan.get("planned_values", {}).get("root_module", {})
    documents = []
    inline_policy_sizes: dict[str, int] = {}

    for resource in _planned_resources(root_module):
        resource_type = resource.get("type")
        if resource_type in {"aws_iam_policy", "aws_iam_role_policy"}:
            attribute = "policy"
            policy_type = "IDENTITY_POLICY"
            validate_resource_type = None
        elif resource_type == "aws_iam_role":
            attribute = "assume_role_policy"
            policy_type = "RESOURCE_POLICY"
            validate_resource_type = "AWS::IAM::AssumeRolePolicyDocument"
        else:
            continue

        address = resource.get("address", resource.get("name", "<unknown>"))
        raw_policy = resource.get("values", {}).get(attribute)
        if not isinstance(raw_policy, str):
            raise ValueError(f"{address} has no rendered {attribute} document")
        try:
            policy = json.loads(raw_policy)
        except json.JSONDecodeError as error:
            raise ValueError(f"{address} contains invalid policy JSON: {error}") from error

        if not isinstance(policy, dict) or not isinstance(policy.get("Statement"), (dict, list)):
            raise ValueError(f"{address} does not contain a valid Statement")

        policy_size = len("".join(raw_policy.split()))
        if resource_type == "aws_iam_policy" and policy_size > MANAGED_POLICY_MAX_SIZE:
            raise ValueError(
                f"{address} exceeds the AWS managed policy size limit "
                f"({policy_size} > {MANAGED_POLICY_MAX_SIZE} characters)"
            )
        if resource_type == "aws_iam_role_policy":
            role_name = resource.get("values", {}).get("role")
            if not isinstance(role_name, str) or not role_name:
                raise ValueError(f"{address} has no known role name for inline policy size validation")
            inline_policy_sizes[role_name] = inline_policy_sizes.get(role_name, 0) + policy_size

        documents.append((address, policy, policy_type, validate_resource_type))

    if not documents:
        raise ValueError("the plan contains no rendered IAM identity policies")

    for role_name, policy_size in inline_policy_sizes.items():
        if policy_size > INLINE_ROLE_POLICIES_MAX_SIZE:
            raise ValueError(
                f"inline policies for role {role_name} exceed the AWS role policy size limit "
                f"({policy_size} > {INLINE_ROLE_POLICIES_MAX_SIZE} characters)"
            )

    return documents


def _wildcard_action_violations(address: str, policy: dict) -> list[str]:
    violations = []
    statements = policy["Statement"]
    if isinstance(statements, dict):
        statements = [statements]

    for index, statement in enumerate(statements):
        actions = statement.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        for action in actions:
            if not isinstance(action, str) or "*" not in action:
                continue
            service_action = action.partition(":")[2]
            is_read_only = service_action.endswith("*") and service_action.startswith(READ_ONLY_WILDCARD_VERBS)
            if not is_read_only:
                sid = statement.get("Sid", f"statement {index + 1}")
                violations.append(f"{address} {sid} has an unapproved wildcard action: {action}")

    return violations


def _validate_with_access_analyzer(
    policy: dict,
    region: str,
    policy_type: str,
    validate_resource_type: str | None,
) -> tuple[list[str], list[str]]:
    command = [
        "aws",
        "accessanalyzer",
        "validate-policy",
        "--policy-document",
        json.dumps(policy, separators=(",", ":")),
    ]
    command.extend(["--policy-type", policy_type])
    if validate_resource_type:
        command.extend(["--validate-policy-resource-type", validate_resource_type])
    command.extend(["--region", region, "--output", "json"])
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode:
        message = result.stderr.strip() or result.stdout.strip()
        raise RuntimeError(f"AWS IAM Access Analyzer validation failed: {message}")

    response = json.loads(result.stdout)
    failures = []
    warnings = []
    for finding in response.get("findings", []):
        finding_type = finding.get("findingType")
        detail = f"{finding.get('issueCode', 'UnknownIssue')}: {finding.get('findingDetails', '')}".strip()
        if finding_type in {"ERROR", "SECURITY_WARNING"}:
            failures.append(detail)
        elif finding_type == "WARNING":
            warnings.append(detail)
    return failures, warnings


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate rendered Terraform IAM identity policies with AWS IAM Access Analyzer."
    )
    parser.add_argument("plan_json", type=Path)
    parser.add_argument("--region", required=True)
    args = parser.parse_args()

    try:
        plan = json.loads(args.plan_json.read_text(encoding="utf-8"))
        policies = _policy_documents(plan)
        failures = []
        warnings = []
        for address, policy, policy_type, resource_type in policies:
            failures.extend(_wildcard_action_violations(address, policy))
            analyzer_failures, analyzer_warnings = _validate_with_access_analyzer(
                policy, args.region, policy_type, resource_type
            )
            failures.extend(f"{address}: {item}" for item in analyzer_failures)
            warnings.extend(f"{address}: {item}" for item in analyzer_warnings)
    except (OSError, json.JSONDecodeError, RuntimeError, ValueError) as error:
        print(f"IAM policy validation failed: {error}", file=sys.stderr)
        return 1

    for warning in warnings:
        print(f"IAM policy warning: {warning}", file=sys.stderr)
    if failures:
        print("IAM policy validation rejected the plan:", file=sys.stderr)
        for failure in failures:
            print(f"  {failure}", file=sys.stderr)
        return 1

    print(f"IAM policy validation passed for {len(policies)} rendered identity policies.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
