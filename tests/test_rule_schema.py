import toml
import yaml
import pytest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
EQL_DIR = REPO_ROOT / "rules" / "eql"
SIGMA_DIR = REPO_ROOT / "rules" / "sigma"

REQUIRED_EQL_METADATA = [
    "id",
    "name",
    "description",
    "severity",
    "mitre_attack",
    "mitre_tactic",
    "author",
    "created",
    "status",
    "index",
    "log_source",
]

REQUIRED_EQL_RULE_FIELDS = [
    "type",
    "query",
]

VALID_SEVERITIES = ["low", "medium", "high", "critical"]
VALID_STATUSES = ["experimental", "production", "deprecated"]


def get_eql_rules():
    return list(EQL_DIR.glob("*.toml"))


def get_sigma_rules():
    return list(SIGMA_DIR.glob("*.yml"))


class TestEqlRuleSchema:
    @pytest.mark.parametrize("rule_path", get_eql_rules(), ids=lambda p: p.name)
    def test_eql_rule_has_required_metadata(self, rule_path):
        rule = toml.load(rule_path)
        assert "metadata" in rule, f"{rule_path.name}: missing [metadata] section"
        metadata = rule["metadata"]
        for field in REQUIRED_EQL_METADATA:
            assert field in metadata, f"{rule_path.name}: missing metadata field '{field}'"

    @pytest.mark.parametrize("rule_path", get_eql_rules(), ids=lambda p: p.name)
    def test_eql_rule_has_valid_severity(self, rule_path):
        rule = toml.load(rule_path)
        severity = rule["metadata"]["severity"]
        assert severity in VALID_SEVERITIES, (
            f"{rule_path.name}: invalid severity '{severity}', expected one of {VALID_SEVERITIES}"
        )

    @pytest.mark.parametrize("rule_path", get_eql_rules(), ids=lambda p: p.name)
    def test_eql_rule_has_valid_status(self, rule_path):
        rule = toml.load(rule_path)
        status = rule["metadata"]["status"]
        assert status in VALID_STATUSES, (
            f"{rule_path.name}: invalid status '{status}', expected one of {VALID_STATUSES}"
        )

    @pytest.mark.parametrize("rule_path", get_eql_rules(), ids=lambda p: p.name)
    def test_eql_rule_has_query(self, rule_path):
        rule = toml.load(rule_path)
        assert "rule" in rule, f"{rule_path.name}: missing [rule] section"
        for field in REQUIRED_EQL_RULE_FIELDS:
            assert field in rule["rule"], f"{rule_path.name}: missing rule field '{field}'"
        assert len(rule["rule"]["query"].strip()) > 0, f"{rule_path.name}: query is empty"

    @pytest.mark.parametrize("rule_path", get_eql_rules(), ids=lambda p: p.name)
    def test_eql_rule_has_mitre_mapping(self, rule_path):
        rule = toml.load(rule_path)
        mitre = rule["metadata"]["mitre_attack"]
        assert isinstance(mitre, list), f"{rule_path.name}: mitre_attack must be a list"
        assert len(mitre) > 0, f"{rule_path.name}: mitre_attack is empty"
        for technique_id in mitre:
            assert technique_id.startswith("T"), (
                f"{rule_path.name}: invalid technique ID '{technique_id}'"
            )

    @pytest.mark.parametrize("rule_path", get_eql_rules(), ids=lambda p: p.name)
    def test_eql_rule_has_alert_section(self, rule_path):
        rule = toml.load(rule_path)
        assert "alert" in rule, f"{rule_path.name}: missing [alert] section"
        assert "risk_score" in rule["alert"], f"{rule_path.name}: missing risk_score"
        score = rule["alert"]["risk_score"]
        assert 0 <= score <= 100, f"{rule_path.name}: risk_score must be between 0 and 100"

    def test_no_duplicate_eql_rule_ids(self):
        seen_ids = {}
        for rule_path in get_eql_rules():
            rule = toml.load(rule_path)
            rule_id = rule["metadata"]["id"]
            assert rule_id not in seen_ids, (
                f"Duplicate rule ID '{rule_id}' in {rule_path.name} and {seen_ids[rule_id]}"
            )
            seen_ids[rule_id] = rule_path.name


class TestSigmaRuleSchema:
    REQUIRED_SIGMA_FIELDS = [
        "title",
        "id",
        "status",
        "level",
        "description",
        "logsource",
        "detection",
    ]

    @pytest.mark.parametrize("rule_path", get_sigma_rules(), ids=lambda p: p.name)
    def test_sigma_rule_has_required_fields(self, rule_path):
        with open(rule_path, "r", encoding="utf-8") as f:
            rule = yaml.safe_load(f)
        for field in self.REQUIRED_SIGMA_FIELDS:
            assert field in rule, f"{rule_path.name}: missing required field '{field}'"

    @pytest.mark.parametrize("rule_path", get_sigma_rules(), ids=lambda p: p.name)
    def test_sigma_rule_has_valid_level(self, rule_path):
        with open(rule_path, "r", encoding="utf-8") as f:
            rule = yaml.safe_load(f)
        valid_levels = ["informational", "low", "medium", "high", "critical"]
        assert rule["level"] in valid_levels, (
            f"{rule_path.name}: invalid level '{rule['level']}'"
        )

    @pytest.mark.parametrize("rule_path", get_sigma_rules(), ids=lambda p: p.name)
    def test_sigma_rule_has_detection_condition(self, rule_path):
        with open(rule_path, "r", encoding="utf-8") as f:
            rule = yaml.safe_load(f)
        detection = rule["detection"]
        assert "condition" in detection, f"{rule_path.name}: detection section missing 'condition'"

    @pytest.mark.parametrize("rule_path", get_sigma_rules(), ids=lambda p: p.name)
    def test_sigma_rule_has_mitre_tags(self, rule_path):
        with open(rule_path, "r", encoding="utf-8") as f:
            rule = yaml.safe_load(f)
        assert "tags" in rule, f"{rule_path.name}: missing tags"
        attack_tags = [t for t in rule["tags"] if t.startswith("attack.t")]
        assert len(attack_tags) > 0, (
            f"{rule_path.name}: no MITRE ATT&CK technique tags found"
        )

    @pytest.mark.parametrize("rule_path", get_sigma_rules(), ids=lambda p: p.name)
    def test_sigma_rule_has_logsource(self, rule_path):
        with open(rule_path, "r", encoding="utf-8") as f:
            rule = yaml.safe_load(f)
        logsource = rule["logsource"]
        assert "product" in logsource or "category" in logsource, (
            f"{rule_path.name}: logsource must have 'product' or 'category'"
        )

    def test_no_duplicate_sigma_rule_ids(self):
        seen_ids = {}
        for rule_path in get_sigma_rules():
            with open(rule_path, "r", encoding="utf-8") as f:
                rule = yaml.safe_load(f)
            rule_id = rule["id"]
            assert rule_id not in seen_ids, (
                f"Duplicate rule ID '{rule_id}' in {rule_path.name} and {seen_ids[rule_id]}"
            )
            seen_ids[rule_id] = rule_path.name
