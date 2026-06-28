# Rule Development Guide

## Rule Formats

This repository supports two detection rule formats:

### EQL Rules (TOML)

EQL rules are stored as `.toml` files in `rules/eql/`. Each file contains three required sections:

```toml
[metadata]
id = "det-XXX"                   # Unique identifier
name = "Rule Name"               # Human-readable name
description = "..."              # What the rule detects and why
severity = "low|medium|high|critical"
mitre_attack = ["T1234.001"]     # MITRE ATT&CK technique IDs
mitre_tactic = ["Tactic Name"]   # MITRE ATT&CK tactic names
author = "detection-as-code-lab"
created = "YYYY-MM-DD"
updated = "YYYY-MM-DD"
status = "experimental|production|deprecated"
index = ["logs-source-*"]        # Target index pattern
log_source = "source-name"       # Log source identifier

[rule]
type = "eql"
language = "eql"
query = '''
<EQL query here>
'''

[alert]
risk_score = 0-100               # Numeric risk score
false_positives = ["..."]        # Known false positive scenarios
response = "..."                 # Recommended analyst response
```

### Sigma Rules (YAML)

Sigma rules are stored as `.yml` files in `rules/sigma/` and follow the [Sigma specification](https://github.com/SigmaHQ/sigma-specification):

```yaml
title: Rule Name
id: det-sigma-XXX
status: production
level: high
description: >
  What the rule detects.
author: detection-as-code-lab
date: YYYY-MM-DD
tags:
  - attack.tactic_name
  - attack.tXXXX.XXX
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    field|modifier: value
  condition: selection
falsepositives:
  - Known false positive scenarios
references:
  - https://reference-url
```

## Writing a New Rule

### Step 1: Identify the Threat

Start from a specific MITRE ATT&CK technique. Document:
- What attacker behavior you want to detect
- Which log source would capture this behavior
- What ECS fields are relevant

### Step 2: Create the Rule File

Use an existing rule as a template. Place EQL rules in `rules/eql/` and Sigma rules in `rules/sigma/`.

Naming convention: `lowercase_descriptive_name.toml` or `.yml`

### Step 3: Create Mock Data

Create a JSON file in `tests/mock_data/` containing:
- At least 2-3 true positive events (events that should trigger the rule)
- Corresponding benign events should be added to `tests/mock_data/benign_events.json`

### Step 4: Write Tests

Add test functions to the appropriate test file:

For EQL rules, add to `tests/test_eql_rules.py`:
- `test_<rule_name>_detects_true_positives` - verify detection against malicious events
- `test_<rule_name>_no_false_positives` - verify no detection against benign events

For Sigma rules, add to `tests/test_sigma_rules.py`:
- Pattern matching tests against mock data
- Structure validation tests

### Step 5: Run Tests Locally

```bash
pytest tests/ -v
```

All tests must pass before committing.

### Step 6: Commit and Push

```bash
git add rules/ tests/
git commit -m "Add detection rule: <rule name> (TXXXX.XXX)"
git push
```

The CI pipeline will automatically validate your changes.

## Rule Quality Checklist

Before submitting a new rule, verify:

- [ ] Rule has a unique ID (no duplicates with existing rules)
- [ ] All required metadata fields are populated
- [ ] Severity and status use valid enum values
- [ ] At least one MITRE ATT&CK technique is mapped
- [ ] Mock data exists for true positive testing
- [ ] False positive scenarios are documented
- [ ] Response guidance is provided for analysts
- [ ] All tests pass locally

## Severity Guidelines

| Severity | Risk Score | Criteria |
|----------|-----------|----------|
| Low | 0-30 | Informational, may be normal activity in some environments |
| Medium | 31-60 | Potentially suspicious, requires investigation |
| High | 61-85 | Likely malicious, should be investigated promptly |
| Critical | 86-100 | Confirmed malicious pattern, requires immediate response |

## Status Lifecycle

1. **experimental**: New rule, not yet validated in production. May produce false positives.
2. **production**: Validated rule with acceptable false positive rate. Safe for automated alerting.
3. **deprecated**: Rule is no longer maintained. Kept for historical reference.
