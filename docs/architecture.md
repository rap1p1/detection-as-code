# Architecture

## Overview

This lab implements a multi-source log ingestion pipeline with detection-as-code workflow. The architecture separates concerns into five layers: collection, processing, storage, detection, and response.

## Data Flow

```
                         Collection Layer
                    ┌───────────────────────┐
                    │                       │
  ┌─────────┐      │   ┌──────────────┐    │
  │ Sysmon  │──────┼──>│  Winlogbeat  │    │
  │ (Win)   │      │   │  (port 5044) │    │
  └─────────┘      │   └──────┬───────┘    │
                    │          │            │
  ┌─────────┐      │   ┌──────┴───────┐    │
  │auth.log │──────┼──>│   Filebeat   │    │
  │nginx.log│      │   │  (port 5044) │    │
  └─────────┘      │   └──────┬───────┘    │
                    │          │            │
  ┌─────────┐      │   ┌──────┴───────┐    │
  │Firewall │──────┼──>│  TCP Input   │    │
  │(JSON)   │      │   │  (port 5045) │    │
  └─────────┘      │   └──────┬───────┘    │
                    └──────────┼────────────┘
                               │
                         Processing Layer
                    ┌──────────┼────────────┐
                    │   ┌──────▼───────┐    │
                    │   │   Logstash   │    │
                    │   │              │    │
                    │   │ - Grok Parse │    │
                    │   │ - ECS Map    │    │
                    │   │ - Noise Drop │    │
                    │   │ - Tagging    │    │
                    │   └──────┬───────┘    │
                    └──────────┼────────────┘
                               │
                         Storage Layer
                    ┌──────────┼────────────┐
                    │   ┌──────▼───────┐    │
                    │   │Elasticsearch │    │
                    │   │              │    │
                    │   │logs-sysmon-* │    │
                    │   │logs-linux-*  │    │
                    │   │logs-nginx-*  │    │
                    │   │logs-firewall │    │
                    │   └──────┬───────┘    │
                    └──────────┼────────────┘
                               │
               ┌───────────────┼───────────────┐
               │               │               │
        Detection Layer   Visualization   Response Layer
        ┌──────▼──────┐  ┌────▼────┐   ┌──────▼──────┐
        │ EQL Rules   │  │ Kibana  │   │ Enrichment  │
        │ Sigma Rules │  │         │   │ Script      │
        │ pytest      │  │         │   │             │
        └─────────────┘  └─────────┘   │ Telegram    │
                                       │ Notify      │
                                       └─────────────┘
```

## Pipeline Design Decisions

### Multi-Pipeline Logstash Configuration

Each log source has its own Logstash pipeline configuration file (`10-sysmon.conf`, `20-linux-auth.conf`, etc.) rather than a single monolithic configuration. This approach:

- Isolates parsing failures to a single source without affecting others
- Allows independent scaling and debugging of each pipeline
- Follows the numbering convention for processing order clarity

### ECS Field Mapping Strategy

All log sources are normalized to Elastic Common Schema fields. The mapping focuses on a minimal set of high-value fields per source rather than attempting to map every available field:

- **Identity**: `user.name`, `user.id`
- **Network**: `source.ip`, `destination.ip`, `destination.port`
- **Process**: `process.executable`, `process.command_line`, `process.pid`
- **Event**: `event.action`, `event.outcome`, `event.module`
- **HTTP**: `http.request.method`, `url.path`, `http.response.status_code`

This selective mapping reduces storage overhead while preserving the fields most commonly used in detection rules.

### Noise Reduction

The Nginx pipeline drops two categories of events before indexing:

1. **Health checks**: `/health`, `/healthz`, `/status`, `/ping` endpoints generate high-volume, low-value events
2. **Static assets**: CSS, JS, image, and font requests are not relevant to security detection

This reduces index size and improves signal-to-noise ratio for analysts.

## Index Naming Convention

All indices follow the pattern `logs-{source}-{date}`:

| Index Pattern | Source | Retention |
|--------------|--------|-----------|
| `logs-sysmon-*` | Windows Sysmon via Winlogbeat | Default |
| `logs-linux-auth-*` | Linux auth.log via Filebeat | Default |
| `logs-nginx-*` | Nginx access logs via Filebeat | Default |
| `logs-firewall-*` | Mock firewall via TCP input | Default |

## Docker Network

All services communicate over a dedicated `detection-lab` bridge network. No ports are exposed between containers except through defined service dependencies. Only Elasticsearch (9200), Kibana (5601), and Logstash (5044, 5045) expose ports to the host.
