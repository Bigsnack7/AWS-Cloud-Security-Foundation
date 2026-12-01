import argparse
import hashlib
import json
import re
import sys
from pathlib import Path


STATE_KEY = "honeypot-soc/dev.tfstate"


def _sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as plan_file:
        for chunk in iter(lambda: plan_file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_provenance(
    metadata,
    run,
    plan_path,
    expected_workflow,
    expected_run_id,
    expected_commit,
    expected_region,
    state_bucket,
    state_region,
):
    if not isinstance(metadata, dict) or not isinstance(run, dict):
        raise ValueError("Plan approval rejected; metadata and source run must be JSON objects.")

    expected_run_id = str(expected_run_id)
    checks = {
        "plan branch": metadata.get("branch") == "main",
        "plan commit": metadata.get("commit_sha") == expected_commit,
        "plan run id": str(metadata.get("run_id")) == expected_run_id,
        "plan region": metadata.get("aws_region") == expected_region,
        "state bucket": metadata.get("state_bucket") == state_bucket,
        "state region": metadata.get("state_region") == state_region,
        "state key": metadata.get("state_key") == STATE_KEY,
        "plan source workflow": run.get("path") == expected_workflow,
        "plan source run id": str(run.get("id")) == expected_run_id,
        "plan source branch": run.get("head_branch") == "main",
        "plan source commit": run.get("head_sha") == metadata.get("commit_sha"),
        "plan source attempt": run.get("run_attempt") == metadata.get("run_attempt"),
        "plan source event": run.get("event") == "workflow_dispatch",
        "plan source status": run.get("status") == "completed",
        "plan source conclusion": run.get("conclusion") == "success",
    }

    commit_sha = metadata.get("commit_sha")
    if not isinstance(commit_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", commit_sha):
        checks["plan commit format"] = False

    attempt = metadata.get("run_attempt")
    if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 1:
        checks["plan attempt format"] = False

    expected_digest = metadata.get("plan_sha256")
    if not isinstance(expected_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
        checks["plan digest format"] = False
    elif _sha256_file(plan_path) != expected_digest:
        checks["plan digest"] = False

    failed = [name for name, passed in checks.items() if not passed]
    if failed:
        raise ValueError("Plan approval rejected; mismatched provenance: " + ", ".join(failed))


def main():
    parser = argparse.ArgumentParser(description="Verify a saved Terraform plan's provenance.")
    parser.add_argument("plan_directory", type=Path)
    parser.add_argument("run_json", type=Path)
    parser.add_argument("--expected-workflow", required=True)
    parser.add_argument("--expected-run-id", required=True)
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--expected-region", required=True)
    parser.add_argument("--state-bucket", required=True)
    parser.add_argument("--state-region", required=True)
    args = parser.parse_args()

    try:
        metadata = json.loads((args.plan_directory / "plan-metadata.json").read_text(encoding="utf-8"))
        run = json.loads(args.run_json.read_text(encoding="utf-8"))
        validate_provenance(
            metadata,
            run,
            args.plan_directory / "tfplan",
            args.expected_workflow,
            args.expected_run_id,
            args.expected_commit,
            args.expected_region,
            args.state_bucket,
            args.state_region,
        )
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 1

    print("The approved plan matches this commit, run attempt, region, backend, and plan digest.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
