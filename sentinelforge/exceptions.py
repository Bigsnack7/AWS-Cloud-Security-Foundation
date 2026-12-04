import fnmatch
import json
from datetime import date
from pathlib import Path
from typing import Any

import yaml


def apply_exceptions(
    report: dict[str, Any],
    exceptions_path: str | Path,
) -> dict[str, Any]:
    path = Path(exceptions_path)
    if not path.exists():
        return report

    if path.suffix.lower() in (".yaml", ".yml"):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    else:
        document = json.loads(path.read_text(encoding="utf-8"))
    exceptions = document.get("exceptions", [])
    violations: list[dict[str, str]] = []
    today = date.today()
    required = (
        "id",
        "check_id",
        "resource_id",
        "owner",
        "reason",
        "created_date",
        "expires_at",
        "evidence_link",
    )

    for exception in exceptions:
        missing = [field for field in required if not exception.get(field)]
        if missing:
            violations.append(
                {
                    "id": exception.get("id", "UNKNOWN"),
                    "error": f"Malformed exception; missing {','.join(missing)}",
                }
            )
            continue
        try:
            created = date.fromisoformat(str(exception["created_date"]))
            expires = date.fromisoformat(str(exception["expires_at"]))
        except ValueError:
            violations.append({"id": exception["id"], "error": "Malformed exception date"})
            continue
        if expires <= today:
            violations.append({"id": exception["id"], "error": "Expired exception"})
            continue
        age = (expires - created).days
        if age > 90:
            violations.append(
                {
                    "id": exception["id"],
                    "error": "Exception exceeds the 90-day maximum",
                }
            )

    for finding in report["findings"]:
        for exception in exceptions:
            if finding["check_id"] != exception.get("check_id"):
                continue
            resource_pattern = exception.get("resource_id", "*")
            evidence_pattern = exception.get("group_name")
            port = exception.get("port")
            resource_matches = fnmatch.fnmatch(finding["resource_id"], resource_pattern)
            group_matches = not evidence_pattern or fnmatch.fnmatch(
                finding.get("evidence", {}).get("group_name", ""),
                evidence_pattern,
            )
            port_matches = port is None or finding.get("evidence", {}).get("from_port") == port
            if resource_matches and group_matches and port_matches:
                finding["disposition"] = "ACCEPTED_EXCEPTION"
                finding["exception"] = {
                    "id": exception["id"],
                    "reason": exception["reason"],
                    "owner": exception["owner"],
                    "expires_at": exception.get("expires_at"),
                    "evidence_link": exception["evidence_link"],
                }
                break

    report["exceptions"] = {
        "source": str(path),
        "document_version": document.get("schema_version"),
        "applied": sum(
            finding["disposition"] == "ACCEPTED_EXCEPTION" for finding in report["findings"]
        ),
        "violations": violations,
    }
    return report
