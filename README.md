# Multi-Source Log Pipeline & Detection-as-Code Lab

A production-style detection engineering lab demonstrating multi-source log ingestion, ECS normalization, detection-as-code workflow with automated testing, alert enrichment, and CI integration.

## Architecture

```
+-----------------+     +------------+     +------------------+     +---------+
| Windows Sysmon  |---->|            |     |                  |     |         |
| (Winlogbeat)    |     |            |     |                  |     |         |
+-----------------+     |            |     |                  |     |         |
                        |  Logstash  |---->|  Elasticsearch   |---->| Kibana  |
+-----------------+     |  (ECS Map) |     |  (Storage)       |     | (UI)    |
| Linux auth.log  |---->|            |     |                  |     |         |
| Nginx access    |     |            |     |                  |     |         |
| (Filebeat)      |     |            |     |                  |     |         |
+-----------------+     |            |     +--------+---------+     +---------+
                        |            |              |
+-----------------+     |            |              v
| Mock Firewall   |---->|            |     +--------+---------+
| (TCP/JSON)      |     +------------+     | Enrichment Script|
+-----------------+                        | (Python)         |
                                           +--------+---------+
+------------------+                                |
| GitHub Actions   |                                v
| (CI: pytest)     |                       +--------+---------+
+------------------+                       | Telegram Notify  |
        |                                  +------------------+
        v
+------------------+
| rules/ + tests/  |
| (Detection-as-   |
|  Code repo)      |
+------------------+
```

## Prerequisites

- Docker and Docker Compose
- Python 3.10+
- Git
- (Optional) Winlogbeat on a Windows host with Sysmon installed

## Quick Start

1. Clone the repository:
   ```bash
   git clone https://github.com/<your-username>/detection-as-code.git
   cd detection-as-code
   ```

2. Start the ELK stack:
   ```bash
   docker-compose up -d
   ```

3. Verify services are running:
   - Elasticsearch: http://localhost:9200
   - Kibana: http://localhost:5601

4. Install Python dependencies:
   ```bash
   pip install -r scripts/requirements.txt
   ```

5. Run detection rule tests:
   ```bash
   pytest tests/ -v
   ```

## Repository Structure

```
detection-as-code/
├── .github/workflows/       GitHub Actions CI pipeline
│   └── validate-rules.yml
├── docker-compose.yml        Docker Compose for ELK stack
├── logstash/
│   ├── pipelines.yml         Multi-pipeline configuration
│   └── pipeline/
│       ├── 10-sysmon.conf    Windows Sysmon ECS mapping
│       ├── 20-linux-auth.conf Linux auth.log parsing
│       ├── 30-nginx.conf     Nginx access log parsing
│       └── 40-firewall.conf  Firewall JSON log parsing
├── filebeat/
│   └── filebeat.yml          Filebeat configuration
├── sample-logs/              Sample log data for testing
├── rules/
│   ├── eql/                  EQL detection rules (TOML format)
│   └── sigma/                Sigma detection rules (YAML format)
├── tests/
│   ├── conftest.py           Pytest fixtures
│   ├── test_rule_schema.py   Schema validation tests
│   ├── test_eql_rules.py     EQL rule functional tests
│   ├── test_sigma_rules.py   Sigma rule functional tests
│   └── mock_data/            Test event data
├── scripts/
│   ├── enrich_alerts.py      Alert enrichment (geo, threat intel)
│   ├── notify_telegram.py    Telegram notification
│   └── requirements.txt      Python dependencies
└── docs/
    ├── architecture.md       Detailed architecture documentation
    └── rule-development-guide.md  Rule authoring guide
```

## Detection Rules

### EQL Rules

EQL rules use TOML format with structured metadata:

| Rule | MITRE ATT&CK | Severity | Log Source |
|------|--------------|----------|------------|
| SSH Brute Force | T1110.001 | High | Linux auth |
| Nginx SQL Injection | T1190 | High | Nginx |
| WMI Event Subscription Persistence | T1546.003 | Critical | Sysmon |
| Suspicious Outbound Connection | T1571 | Medium | Firewall |

### Sigma Rules

| Rule | MITRE ATT&CK | Level | Log Source |
|------|--------------|-------|------------|
| Suspicious PowerShell Execution | T1059.001 | High | Windows Process Creation |
| Suspicious User Creation + Login | T1136.001 | High | Linux auth |

## Testing

All detection rules are validated through automated tests that run without requiring a live Elasticsearch instance:

- **Schema validation**: Ensures all rules have required metadata fields, valid severity/status enums, MITRE ATT&CK mappings, and unique IDs.
- **Functional tests**: Validates detection logic against mock event data, checking both true positive detection and false positive rejection.

```bash
pytest tests/ -v
```

## CI Pipeline

The GitHub Actions workflow triggers on push or pull request to `rules/` or `tests/` directories. It runs all three test suites (schema, EQL, Sigma) and reports pass/fail status.

## Alert Enrichment

The enrichment script queries Elasticsearch for recent alerts and adds:
- IP geolocation (country, city, ISP) via ip-api.com
- VirusTotal reputation scores (optional, requires API key)
- AbuseIPDB abuse confidence scores (optional, requires API key)

```bash
python scripts/enrich_alerts.py --index "logs-*" --minutes 60

python scripts/enrich_alerts.py --dry-run --index "logs-firewall-*" --minutes 30
```

## Telegram Notifications

Enriched alerts can be forwarded to Telegram:

```bash
export TELEGRAM_BOT_TOKEN="your-bot-token"
export TELEGRAM_CHAT_ID="your-chat-id"
python scripts/notify_telegram.py --index "logs-*" --minutes 30
```

## Log Sources and ECS Mapping

All log sources are normalized to Elastic Common Schema (ECS):

| Source | Key ECS Fields |
|--------|---------------|
| Sysmon | `process.executable`, `process.command_line`, `user.name`, `source.ip`, `destination.ip` |
| Linux auth | `source.ip`, `user.name`, `event.action`, `event.outcome` |
| Nginx | `source.ip`, `http.request.method`, `url.path`, `http.response.status_code` |
| Firewall | `source.ip`, `destination.ip`, `destination.port`, `network.transport`, `event.action` |

## References

- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [Elastic Common Schema](https://www.elastic.co/guide/en/ecs/current/index.html)
- [Sigma Specification](https://github.com/SigmaHQ/sigma-specification)
- [Event Query Language (EQL)](https://www.elastic.co/guide/en/elasticsearch/reference/current/eql.html)
- [Logstash Filter Plugins](https://www.elastic.co/guide/en/logstash/current/filter-plugins.html)
