import yaml
import pytest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
SIGMA_DIR = REPO_ROOT / "rules" / "sigma"


def get_sigma_rules():
    return list(SIGMA_DIR.glob("*.yml"))


class TestSigmaRuleLogic:
    """
    Validate Sigma rule detection logic against mock event data.
    These tests verify that the Sigma selection criteria would match
    the expected events when applied by a Sigma-compatible backend.
    """

    @pytest.mark.parametrize("rule_path", get_sigma_rules(), ids=lambda p: p.name)
    def test_sigma_detection_has_named_selections(self, rule_path):
        with open(rule_path, "r", encoding="utf-8") as f:
            rule = yaml.safe_load(f)
        detection = rule["detection"]
        selections = [k for k in detection.keys() if k.startswith("selection")]
        assert len(selections) > 0, (
            f"{rule_path.name}: detection must have at least one selection_* key"
        )

    def test_powershell_rule_covers_encoded_commands(self, suspicious_powershell_events):
        rule_path = SIGMA_DIR / "windows_suspicious_powershell.yml"
        with open(rule_path, "r", encoding="utf-8") as f:
            rule = yaml.safe_load(f)
        encoded_patterns = rule["detection"]["selection_encoded"]["process.command_line|contains"]
        encoded_events = [
            e for e in suspicious_powershell_events
            if any(
                p.lower() in e.get("process", {}).get("command_line", "").lower()
                for p in encoded_patterns
            )
        ]
        assert len(encoded_events) >= 1, (
            "PowerShell rule should detect at least one encoded command event"
        )

    def test_powershell_rule_covers_download_cradles(self, suspicious_powershell_events):
        rule_path = SIGMA_DIR / "windows_suspicious_powershell.yml"
        with open(rule_path, "r", encoding="utf-8") as f:
            rule = yaml.safe_load(f)
        download_patterns = rule["detection"]["selection_download"]["process.command_line|contains"]
        download_events = [
            e for e in suspicious_powershell_events
            if any(
                p.lower() in e.get("process", {}).get("command_line", "").lower()
                for p in download_patterns
            )
        ]
        assert len(download_events) >= 1, (
            "PowerShell rule should detect at least one download cradle event"
        )

    def test_powershell_rule_covers_policy_bypass(self, suspicious_powershell_events):
        rule_path = SIGMA_DIR / "windows_suspicious_powershell.yml"
        with open(rule_path, "r", encoding="utf-8") as f:
            rule = yaml.safe_load(f)
        bypass_patterns = rule["detection"]["selection_policy_bypass"]["process.command_line|contains"]
        bypass_events = [
            e for e in suspicious_powershell_events
            if any(
                p.lower() in e.get("process", {}).get("command_line", "").lower()
                for p in bypass_patterns
            )
        ]
        assert len(bypass_events) >= 1, (
            "PowerShell rule should detect at least one execution policy bypass event"
        )

    def test_powershell_rule_no_false_positives(self, benign_events):
        rule_path = SIGMA_DIR / "windows_suspicious_powershell.yml"
        with open(rule_path, "r", encoding="utf-8") as f:
            rule = yaml.safe_load(f)
        all_patterns = []
        for key in ["selection_encoded", "selection_download", "selection_amsi_bypass", "selection_policy_bypass"]:
            patterns = rule["detection"][key].get("process.command_line|contains", [])
            all_patterns.extend(patterns)
        benign_sysmon = [
            e for e in benign_events
            if e.get("labels", {}).get("source") == "windows-sysmon"
        ]
        for event in benign_sysmon:
            cmd = event.get("process", {}).get("command_line", "")
            matches = [p for p in all_patterns if p.lower() in cmd.lower()]
            assert len(matches) == 0, (
                f"Benign event command '{cmd}' matched patterns: {matches}"
            )

    def test_user_creation_rule_structure(self):
        rule_path = SIGMA_DIR / "linux_suspicious_user_creation.yml"
        with open(rule_path, "r", encoding="utf-8") as f:
            rule = yaml.safe_load(f)
        assert rule["logsource"]["product"] == "linux"
        assert "selection_useradd" in rule["detection"]
        assert rule["detection"]["selection_useradd"]["event.action"] == "user_created"
