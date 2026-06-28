"""
Telegram Alert Notification Script

Queries Elasticsearch for recent enriched alerts and sends formatted
notifications to a Telegram chat via the Bot API.

Prerequisites:
- Create a Telegram bot via @BotFather and obtain the bot token
- Get your chat ID by messaging @userinfobot

Usage:
    export TELEGRAM_BOT_TOKEN="your-bot-token"
    export TELEGRAM_CHAT_ID="your-chat-id"
    python notify_telegram.py --index "logs-*" --minutes 30
"""

import argparse
import logging
import os
import sys
from datetime import datetime, timedelta, timezone

import requests
from elasticsearch import Elasticsearch


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
log = logging.getLogger(__name__)

ES_HOST = os.getenv("ELASTICSEARCH_HOST", "localhost")
ES_PORT = os.getenv("ELASTICSEARCH_PORT", "9200")
BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")


def get_es_client():
    return Elasticsearch(f"http://{ES_HOST}:{ES_PORT}")


def query_enriched_alerts(es, index, minutes):
    now = datetime.now(timezone.utc)
    time_from = now - timedelta(minutes=minutes)

    body = {
        "query": {
            "bool": {
                "must": [
                    {"range": {"@timestamp": {"gte": time_from.isoformat()}}},
                    {"exists": {"field": "threat.enrichment.enriched_at"}},
                ],
            }
        },
        "size": 20,
        "sort": [{"@timestamp": {"order": "desc"}}],
    }

    result = es.search(index=index, body=body)
    return result["hits"]["hits"]


def format_alert_message(hit):
    doc = hit["_source"]
    source = doc.get("labels", {}).get("source", "unknown")
    timestamp = doc.get("@timestamp", "N/A")
    src_ip = doc.get("source", {}).get("ip", "N/A")
    dst_ip = doc.get("destination", {}).get("ip", "N/A")
    action = doc.get("event", {}).get("action", "N/A")
    host = doc.get("host", {}).get("name", "N/A")
    user = doc.get("user", {}).get("name", "N/A")

    enrichment = doc.get("threat", {}).get("enrichment", {})
    geo = doc.get("geo", {})
    country = geo.get("country_name", "N/A")
    city = geo.get("city", "N/A")
    is_malicious = enrichment.get("is_known_malicious", False)

    vt = enrichment.get("virustotal", {})
    abuse = enrichment.get("abuseipdb", {})

    severity_icon = "\xf0\x9f\x94\xb4" if is_malicious else "\xf0\x9f\x9f\xa1"

    lines = [
        f"{'ALERT':-^30}",
        f"Source: {source}",
        f"Time: {timestamp}",
        f"Host: {host}",
        f"User: {user}",
        f"Action: {action}",
        f"Source IP: {src_ip}",
        f"Destination IP: {dst_ip}",
        "",
        "Enrichment:",
        f"  Country: {country}",
        f"  City: {city}",
        f"  Known Malicious: {'Yes' if is_malicious else 'No'}",
    ]

    if vt:
        lines.append(f"  VirusTotal: {vt.get('malicious_count', 0)}/{vt.get('total_engines', 0)} detections")

    if abuse:
        lines.append(f"  AbuseIPDB: {abuse.get('abuse_confidence_score', 0)}% confidence")

    return "\n".join(lines)


def send_telegram_message(message):
    if not BOT_TOKEN or not CHAT_ID:
        log.error("TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID must be set")
        return False

    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    payload = {
        "chat_id": CHAT_ID,
        "text": f"```\n{message}\n```",
        "parse_mode": "MarkdownV2",
    }

    try:
        resp = requests.post(url, json=payload, timeout=10)
        if resp.status_code == 200:
            log.info("Telegram notification sent")
            return True
        else:
            log.error("Telegram API error: %s %s", resp.status_code, resp.text)
            return False
    except requests.RequestException as e:
        log.error("Failed to send Telegram notification: %s", e)
        return False


def main():
    parser = argparse.ArgumentParser(description="Send enriched alert notifications to Telegram")
    parser.add_argument("--index", default="logs-*", help="Elasticsearch index pattern")
    parser.add_argument("--minutes", type=int, default=30, help="Time window in minutes")
    parser.add_argument("--dry-run", action="store_true", help="Print messages without sending to Telegram")
    args = parser.parse_args()

    if not args.dry_run and (not BOT_TOKEN or not CHAT_ID):
        log.error("Set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID environment variables")
        sys.exit(1)

    es = get_es_client()
    if not es.ping():
        log.error("Cannot connect to Elasticsearch at %s:%s", ES_HOST, ES_PORT)
        sys.exit(1)

    log.info("Querying enriched alerts from '%s' (last %d minutes)", args.index, args.minutes)
    hits = query_enriched_alerts(es, args.index, args.minutes)
    log.info("Found %d enriched alerts", len(hits))

    for hit in hits:
        message = format_alert_message(hit)
        if args.dry_run:
            log.info("[DRY RUN] Would send:\n%s", message)
        else:
            send_telegram_message(message)

    log.info("Notification process complete. Sent %d alerts.", len(hits))


if __name__ == "__main__":
    main()
