from sentinelforge.models import Finding


def _public_ranges(permission: dict) -> list[str]:
    ranges = [
        item["CidrIp"]
        for item in permission.get("IpRanges", [])
        if item.get("CidrIp") == "0.0.0.0/0"
    ]
    ranges.extend(
        item["CidrIpv6"]
        for item in permission.get("Ipv6Ranges", [])
        if item.get("CidrIpv6") == "::/0"
    )
    return ranges


def scan_ec2(client) -> list[Finding]:
    findings: list[Finding] = []
    group_pages = client.get_paginator("describe_security_groups").paginate()
    for page in group_pages:
        for group in page.get("SecurityGroups", []):
            group_id = group["GroupId"]
            for permission in group.get("IpPermissions", []):
                public_ranges = _public_ranges(permission)
                if not public_ranges:
                    continue
                protocol = permission.get("IpProtocol", "unknown")
                from_port = permission.get("FromPort")
                to_port = permission.get("ToPort")
                findings.append(
                    Finding(
                        check_id="ec2-public-ingress",
                        service="ec2",
                        resource_id=group_id,
                        severity="HIGH",
                        title="Security group permits ingress from the entire internet",
                        description=(
                            "A security-group ingress rule includes 0.0.0.0/0 or ::/0. "
                            "Intentionally exposed honeypot listeners are still reported."
                        ),
                        remediation=(
                            "Restrict the ingress CIDR to approved sources or document and "
                            "accept the intended honeypot exposure."
                        ),
                        evidence={
                            "protocol": protocol,
                            "from_port": from_port,
                            "to_port": to_port,
                            "public_ranges": public_ranges,
                            "group_name": group.get("GroupName"),
                        },
                    )
                )

    volume_pages = client.get_paginator("describe_volumes").paginate()
    for page in volume_pages:
        for volume in page.get("Volumes", []):
            if volume.get("Encrypted", False):
                continue
            findings.append(
                Finding(
                    check_id="ec2-unencrypted-ebs-volume",
                    service="ec2",
                    resource_id=volume["VolumeId"],
                    severity="HIGH",
                    title="EBS volume is not encrypted",
                    description="The EBS volume is reported as unencrypted.",
                    remediation=(
                        "Plan an encrypted replacement volume and data migration; "
                        "enabling account encryption defaults does not encrypt this volume."
                    ),
                    evidence={
                        "state": volume.get("State"),
                        "availability_zone": volume.get("AvailabilityZone"),
                        "attached_instance_ids": [
                            attachment.get("InstanceId")
                            for attachment in volume.get("Attachments", [])
                        ],
                    },
                )
            )
    try:
        ebs_default = client.get_ebs_encryption_by_default()
    except AttributeError:
        ebs_default = None
    if ebs_default is not None and not ebs_default.get("EbsEncryptionByDefault", False):
        findings.append(
            Finding(
                check_id="ec2-ebs-default-encryption-disabled",
                service="ec2",
                resource_id="us-east-1",
                severity="HIGH",
                title="EBS default encryption is disabled",
                description="New EBS volumes are not automatically encrypted by default.",
                remediation="Enable account-wide EBS encryption by default in us-east-1.",
                evidence={"region": "us-east-1"},
            )
        )
    return findings
