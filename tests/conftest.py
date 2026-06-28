import json
import os
from pathlib import Path
import pytest


REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = REPO_ROOT / "rules"
MOCK_DATA_DIR = Path(__file__).resolve().parent / "mock_data"


@pytest.fixture
def eql_rules_dir():
    return RULES_DIR / "eql"


@pytest.fixture
def sigma_rules_dir():
    return RULES_DIR / "sigma"


@pytest.fixture
def eql_rule_files(eql_rules_dir):
    return list(eql_rules_dir.glob("*.toml"))


@pytest.fixture
def sigma_rule_files(sigma_rules_dir):
    return list(sigma_rules_dir.glob("*.yml"))


def load_mock_data(filename):
    filepath = MOCK_DATA_DIR / filename
    with open(filepath, "r", encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture
def benign_events():
    return load_mock_data("benign_events.json")


@pytest.fixture
def brute_force_events():
    return load_mock_data("brute_force_ssh.json")


@pytest.fixture
def sql_injection_events():
    return load_mock_data("nginx_sql_injection.json")


@pytest.fixture
def wmi_persistence_events():
    return load_mock_data("wmi_persistence.json")


@pytest.fixture
def suspicious_outbound_events():
    return load_mock_data("suspicious_outbound.json")


@pytest.fixture
def suspicious_powershell_events():
    return load_mock_data("suspicious_powershell.json")
