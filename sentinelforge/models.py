from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


@dataclass(frozen=True)
class Finding:
    check_id: str
    service: str
    resource_id: str
    severity: Severity
    title: str
    description: str
    remediation: str
    evidence: dict[str, Any]
    finding_id: str = ""
    scan_timestamp: str = ""
    account_id: str = ""
    region: str = ""
    status: str = "FINDING"
    cis_control: str | None = None

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["severity"] = (
            self.severity.value
            if isinstance(self.severity, Severity)
            else str(self.severity).upper()
        )
        if not value["finding_id"]:
            value["finding_id"] = str(uuid4())
        if not value["scan_timestamp"]:
            value["scan_timestamp"] = datetime.now(timezone.utc).isoformat()
        return value
