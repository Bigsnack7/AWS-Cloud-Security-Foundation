import json
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
TERRAFORM = ROOT / "terraform"
QUERY_DIRECTORY = ROOT / "detections" / "cloudwatch-logs-insights"


def _file_log_config(template_path):
    source = template_path.read_text(encoding="utf-8")
    match = re.search(
        r"amazon-cloudwatch-agent\.json <<'CWCONFIG'\n(.*?)\nCWCONFIG",
        source,
        re.DOTALL,
    )
    if match is None:
        raise AssertionError(f"CloudWatch Agent file config not found in {template_path}")
    rendered = re.sub(r"\$\{([a-zA-Z0-9_]+)\}", r"\1", match.group(1))
    return json.loads(rendered)


def _windows_event_block(source, event_name):
    match = re.search(
        rf'event_name\s*=\s*"{re.escape(event_name)}"\s+(.*?)\n\s*\}}',
        source,
        re.DOTALL,
    )
    if match is None:
        raise AssertionError(f"Windows event collection not found for {event_name}")
    return match.group(1)


class TelemetryContractTests(unittest.TestCase):
    def test_query_files_map_to_existing_log_groups(self):
        locals_source = (TERRAFORM / "locals.tf").read_text(encoding="utf-8")
        mapping_match = re.search(
            r"query_log_groups\s*=\s*\{(.*?)^\s*\}",
            locals_source,
            re.DOTALL | re.MULTILINE,
        )
        self.assertIsNotNone(mapping_match)
        mappings = dict(
            re.findall(
                r"^\s*([a-z0-9-]+)\s*=\s*\[([^\]]*)\]\s*$",
                mapping_match.group(1),
                re.MULTILINE,
            )
        )
        query_names = {path.stem for path in QUERY_DIRECTORY.glob("*.sql")}
        self.assertEqual(query_names, set(mappings))

        mapped_groups = {
            group
            for value in mappings.values()
            for group in re.findall(r'"([^"]+)"', value)
        }
        monitoring_source = (
            TERRAFORM / "modules" / "monitoring" / "main.tf"
        ).read_text(encoding="utf-8")
        created_groups = {
            f"/honeypot/${{var.environment}}/{suffix}"
            for suffix in re.findall(
                r'"/honeypot/\$\{var\.environment\}/([^"]+)"',
                monitoring_source,
            )
        }
        self.assertTrue(mapped_groups)
        self.assertLessEqual(mapped_groups, created_groups)

    def test_linux_and_web_agent_files_reach_expected_log_groups(self):
        cases = {
            "linux-honeypot": {
                "/opt/cowrie/cowrie/var/log/cowrie/cowrie.json": "cowrie_log_group_name",
                "/var/log/messages": "system_log_group_name",
                "/var/log/secure": "system_log_group_name",
                "/var/log/honeypot/health.json": "health_log_group_name",
            },
            "web-honeypot": {
                "/var/log/webdecoy/access.json": "access_log_group_name",
                "/var/log/messages": "system_log_group_name",
                "/var/log/honeypot/health.json": "health_log_group_name",
            },
        }
        for module_name, expected in cases.items():
            with self.subTest(module=module_name):
                config = _file_log_config(
                    TERRAFORM
                    / "modules"
                    / module_name
                    / "user-data.sh.tftpl"
                )
                collected = {
                    item["file_path"]: item["log_group_name"]
                    for item in config["logs"]["logs_collected"]["files"]["collect_list"]
                }
                self.assertEqual(expected, collected)

    def test_windows_agent_collects_security_sysmon_powershell_and_health(self):
        source = (
            TERRAFORM / "modules" / "windows-honeypot" / "main.tf"
        ).read_text(encoding="utf-8")
        expected = {
            "Security": ({4625}, "security_log_group_name"),
            "System": ({104, 7045}, "system_log_group_name"),
            "Microsoft-Windows-Sysmon/Operational": (
                {1, 3, 11, 13, 22},
                "sysmon_log_group_name",
            ),
            "Microsoft-Windows-PowerShell/Operational": (
                {4104},
                "powershell_log_group_name",
            ),
        }
        for event_name, (required_ids, log_group) in expected.items():
            with self.subTest(event=event_name):
                block = _windows_event_block(source, event_name)
                event_ids = re.search(r"event_ids\s*=\s*\[([^\]]+)\]", block)
                self.assertIsNotNone(event_ids)
                observed_ids = {int(value) for value in re.findall(r"\d+", event_ids.group(1))}
                self.assertTrue(required_ids <= observed_ids)
                self.assertIn(f'event_format    = "xml"', block)
                self.assertIn(f'log_group_name  = var.{log_group}', block)

        health_template = (
            TERRAFORM / "modules" / "windows-honeypot" / "user-data.ps1.tftpl"
        ).read_text(encoding="utf-8")
        self.assertIn("AmazonCloudWatchAgent", health_template)
        self.assertIn("cloudwatch_agent_config", health_template)
        self.assertIn("AgentConfigPath", health_template)

        sysmon_xml = (
            TERRAFORM / "modules" / "windows-honeypot" / "sysmon-config.xml"
        ).read_text(encoding="utf-8")
        root = ET.fromstring(sysmon_xml)
        self.assertEqual("Sysmon", root.tag)
        self.assertIsNotNone(root.find(".//ProcessCreate"))
        self.assertIsNotNone(root.find(".//NetworkConnect"))

    def test_ssm_health_fix_creates_directory_and_propagates_script_failure(self):
        payload = json.loads(
            (TERRAFORM / "ssm" / "ssm-health-fix.json").read_text(encoding="utf-8")
        )
        commands = payload["commands"]
        self.assertIn(
            "New-Item -ItemType Directory -Force -Path 'C:\\ProgramData\\Honeypot'",
            commands[0],
        )
        self.assertIn(
            "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }",
            commands[3],
        )

    def test_rdp_brute_force_query_preserves_4625_threshold_and_window(self):
        query = (
            QUERY_DIRECTORY / "windows-rdp-brute-force.sql"
        ).read_text(encoding="utf-8")
        normalized = re.sub(r"\s+", " ", query)
        self.assertRegex(normalized, r"EventID.*4625")
        self.assertRegex(normalized, r"Data Name='IpAddress'")
        self.assertIn("bin(5m)", normalized)
        self.assertIn("failures >= 5", normalized)


if __name__ == "__main__":
    unittest.main()
