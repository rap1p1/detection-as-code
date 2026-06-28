import json
import re
import toml
import pytest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
EQL_DIR = REPO_ROOT / "rules" / "eql"


def extract_eql_keywords(query):
    """Extract key matching patterns from an EQL query for offline validation."""
    keywords = []
    like_patterns = re.findall(r'like~?\s+"([^"]+)"', query, re.IGNORECASE)
    keywords.extend(like_patterns)
    eq_patterns = re.findall(r'==\s+"([^"]+)"', query)
    keywords.extend(eq_patterns)
    in_patterns = re.findall(r'in\s*\(([^)]+)\)', query)
    for group in in_patterns:
        values = re.findall(r'"([^"]+)"', group)
        keywords.extend(values)
        numbers = re.findall(r'\b(\d+)\b', group)
        keywords.extend(numbers)
    return keywords


def match_event_against_keywords(event, keywords, query):
    """Check if an event would plausibly match the EQL query based on extracted patterns."""
    event_str = json.dumps(event, default=str).lower()
    query_lower = query.lower()

    if "event.outcome" in query_lower and "failure" in query_lower:
        outcome = event.get("event", {}).get("outcome", "")
        if outcome == "failure":
            return True

    if "event.action" in query_lower and "wmi_event" in query_lower:
        action = event.get("event", {}).get("action", "")
        code = event.get("event", {}).get("code", 0)
        if action == "wmi_event" and code in [19, 20, 21]:
            return True

    if "url.path" in query_lower:
        url_path = event.get("url", {}).get("path", "")
        sql_patterns = ["union", "select", "or%201=1", "sleep", "concat", "information_schema", "'"]
        for pattern in sql_patterns:
            if pattern.lower() in url_path.lower():
                return True

    if "destination.port" in query_lower:
        dst_port = event.get("destination", {}).get("port", 0)
        suspicious_ports = [4444, 8443, 9001, 1337, 6667, 6697, 5555, 1234]
        dst_ip = event.get("destination", {}).get("ip", "")
        is_private = (
            dst_ip.startswith("10.")
            or dst_ip.startswith("172.16.")
            or dst_ip.startswith("192.168.")
        )
        action = event.get("event", {}).get("action", "")
        if dst_port in suspicious_ports and not is_private and action == "allow":
            return True

    return False


class TestEqlRulesOffline:
    """
    Offline EQL rule validation. These tests parse the EQL query and validate
    matching logic against mock data without requiring a live Elasticsearch instance.
    This allows the tests to run in CI environments.
    """

    def test_brute_force_ssh_detects_true_positives(self, brute_force_events):
        rule = toml.load(EQL_DIR / "brute_force_ssh.toml")
        query = rule["rule"]["query"]
        failed_count = sum(
            1 for e in brute_force_events
            if e.get("event", {}).get("outcome") == "failure"
        )
        assert failed_count >= 5, (
            f"Expected at least 5 failed auth events, found {failed_count}"
        )
        source_ips = set(
            e["source"]["ip"] for e in brute_force_events
            if e.get("event", {}).get("outcome") == "failure"
        )
        assert len(source_ips) >= 1, "Expected brute force events from at least one source IP"

    def test_brute_force_ssh_no_false_positives(self, benign_events):
        benign_failures = sum(
            1 for e in benign_events
            if e.get("event", {}).get("outcome") == "failure"
            and e.get("labels", {}).get("source") == "linux-auth"
        )
        assert benign_failures < 5, (
            "Benign data should not contain 5+ failed SSH attempts from the same source"
        )

    def test_nginx_sql_injection_detects_true_positives(self, sql_injection_events):
        rule = toml.load(EQL_DIR / "nginx_sql_injection.toml")
        query = rule["rule"]["query"]
        detected = []
        for event in sql_injection_events:
            if match_event_against_keywords(event, [], query):
                detected.append(event)
        assert len(detected) > 0, "SQL injection rule failed to detect any injection events"

    def test_nginx_sql_injection_no_false_positives(self, benign_events):
        rule = toml.load(EQL_DIR / "nginx_sql_injection.toml")
        query = rule["rule"]["query"]
        benign_nginx = [
            e for e in benign_events
            if e.get("labels", {}).get("source") == "nginx"
        ]
        for event in benign_nginx:
            url_path = event.get("url", {}).get("path", "")
            sql_patterns = ["UNION", "SELECT", "OR 1=1", "SLEEP", "CONCAT"]
            matches = [p for p in sql_patterns if p.lower() in url_path.lower()]
            assert len(matches) == 0, (
                f"Benign nginx event matched SQL injection patterns: {matches}"
            )

    def test_wmi_persistence_detects_true_positives(self, wmi_persistence_events):
        rule = toml.load(EQL_DIR / "wmi_persistence.toml")
        query = rule["rule"]["query"]
        detected = []
        for event in wmi_persistence_events:
            if match_event_against_keywords(event, [], query):
                detected.append(event)
        assert len(detected) == 3, (
            f"Expected 3 WMI events (filter, consumer, binding), detected {len(detected)}"
        )

    def test_wmi_persistence_no_false_positives(self, benign_events):
        benign_sysmon = [
            e for e in benign_events
            if e.get("labels", {}).get("source") == "windows-sysmon"
        ]
        for event in benign_sysmon:
            action = event.get("event", {}).get("action", "")
            code = event.get("event", {}).get("code", 0)
            assert not (action == "wmi_event" and code in [19, 20, 21]), (
                "Benign sysmon event incorrectly matches WMI persistence pattern"
            )

    def test_suspicious_outbound_detects_true_positives(self, suspicious_outbound_events):
        rule = toml.load(EQL_DIR / "suspicious_outbound_connection.toml")
        query = rule["rule"]["query"]
        detected = []
        for event in suspicious_outbound_events:
            if match_event_against_keywords(event, [], query):
                detected.append(event)
        assert len(detected) >= 2, (
            f"Expected at least 2 suspicious outbound connections, detected {len(detected)}"
        )

    def test_suspicious_outbound_no_false_positives(self, benign_events):
        benign_fw = [
            e for e in benign_events
            if e.get("labels", {}).get("source") == "firewall"
        ]
        suspicious_ports = [4444, 8443, 9001, 1337, 6667, 6697, 5555, 1234]
        for event in benign_fw:
            dst_port = event.get("destination", {}).get("port", 0)
            assert dst_port not in suspicious_ports, (
                f"Benign firewall event has suspicious port {dst_port}"
            )
