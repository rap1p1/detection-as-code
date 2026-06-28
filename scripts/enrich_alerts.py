"""
Alert Enrichment Script

Queries Elasticsearch for recent alerts, enriches them with threat intelligence
and geolocation data, and writes the enriched fields back to the original documents.

Enrichment sources:
- ip-api.com (free, no API key required) for IP geolocation
- VirusTotal API (optional, requires API key) for IP reputation
- AbuseIPDB API (optional, requires API key) for abuse confidence score

Usage:
    python enrich_alerts.py --index "logs-*" --minutes 60
    python enrich_alerts.py --index "logs-firewall-*" --minutes 30 --dry-run
"""

import argparse
import json
import logging
import os
import sys
import time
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
VT_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")

IP_CACHE = {}


def get_es_client():
    return Elasticsearch(f"http://{ES_HOST}:{ES_PORT}")


def query_recent_alerts(es, index, minutes):
    now = datetime.now(timezone.utc)
    time_from = now - timedelta(minutes=minutes)

    body = {
        "query": {
            "bool": {
                "must": [
                    {"range": {"@timestamp": {"gte": time_from.isoformat()}}},
                ],
                "should": [
                    {"exists": {"field": "source.ip"}},
                    {"exists": {"field": "destination.ip"}},
                ],
                "minimum_should_match": 1,
            }
        },
        "size": 100,
        "sort": [{"@timestamp": {"order": "desc"}}],
    }

    result = es.search(index=index, body=body)
    return result["hits"]["hits"]


def enrich_ip_geolocation(ip):
    if ip in IP_CACHE:
        return IP_CACHE[ip]

    if ip.startswith(("10.", "172.16.", "172.17.", "172.18.", "172.19.",
                      "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
                      "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
                      "172.30.", "172.31.", "192.168.")):
        result = {"geo": {"country_name": "Private Network", "city": "N/A"}, "is_private": True}
        IP_CACHE[ip] = result
        return result

    try:
        resp = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
        if resp.status_code == 200:
            data = resp.json()
            result = {
                "geo": {
                    "country_name": data.get("country", "Unknown"),
                    "country_iso": data.get("countryCode", ""),
                    "city": data.get("city", "Unknown"),
                    "region": data.get("regionName", ""),
                    "latitude": data.get("lat"),
                    "longitude": data.get("lon"),
                    "isp": data.get("isp", ""),
                    "org": data.get("org", ""),
                    "as_number": data.get("as", ""),
                },
                "is_private": False,
            }
            IP_CACHE[ip] = result
            time.sleep(0.5)
            return result
    except requests.RequestException as e:
        log.warning("Geolocation lookup failed for %s: %s", ip, e)

    return None


def enrich_virustotal(ip):
    if not VT_API_KEY:
        return None

    try:
        headers = {"x-apikey": VT_API_KEY}
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers=headers,
            timeout=10,
        )
        if resp.status_code == 200:
            data = resp.json()
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            malicious = stats.get("malicious", 0)
            total = sum(stats.values()) if stats else 0
            return {
                "source": "virustotal",
                "malicious_count": malicious,
                "total_engines": total,
                "reputation_score": data.get("data", {}).get("attributes", {}).get("reputation", 0),
                "is_known_malicious": malicious > 3,
            }
        time.sleep(15)
    except requests.RequestException as e:
        log.warning("VirusTotal lookup failed for %s: %s", ip, e)

    return None


def enrich_abuseipdb(ip):
    if not ABUSEIPDB_API_KEY:
        return None

    try:
        headers = {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}
        params = {"ipAddress": ip, "maxAgeInDays": 90}
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers=headers,
            params=params,
            timeout=10,
        )
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            return {
                "source": "abuseipdb",
                "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
                "total_reports": data.get("totalReports", 0),
                "is_known_malicious": data.get("abuseConfidenceScore", 0) > 50,
            }
    except requests.RequestException as e:
        log.warning("AbuseIPDB lookup failed for %s: %s", ip, e)

    return None


def build_enrichment_doc(ip):
    enrichment = {"threat": {"enrichment": {}}}

    geo_data = enrich_ip_geolocation(ip)
    if geo_data:
        enrichment["geo"] = geo_data["geo"]
        enrichment["threat"]["enrichment"]["geo_resolved"] = True

    vt_data = enrich_virustotal(ip)
    if vt_data:
        enrichment["threat"]["enrichment"]["virustotal"] = vt_data

    abuse_data = enrich_abuseipdb(ip)
    if abuse_data:
        enrichment["threat"]["enrichment"]["abuseipdb"] = abuse_data

    if vt_data and vt_data.get("is_known_malicious"):
        enrichment["threat"]["enrichment"]["is_known_malicious"] = True
    elif abuse_data and abuse_data.get("is_known_malicious"):
        enrichment["threat"]["enrichment"]["is_known_malicious"] = True
    else:
        enrichment["threat"]["enrichment"]["is_known_malicious"] = False

    enrichment["threat"]["enrichment"]["enriched_at"] = datetime.now(timezone.utc).isoformat()
    return enrichment


def enrich_alerts(es, index, minutes, dry_run=False):
    log.info("Querying alerts from index '%s' (last %d minutes)", index, minutes)
    hits = query_recent_alerts(es, index, minutes)
    log.info("Found %d alerts to enrich", len(hits))

    enriched_count = 0
    for hit in hits:
        doc = hit["_source"]
        doc_id = hit["_id"]
        doc_index = hit["_index"]

        ips_to_enrich = set()
        src_ip = doc.get("source", {}).get("ip")
        dst_ip = doc.get("destination", {}).get("ip")
        if src_ip:
            ips_to_enrich.add(src_ip)
        if dst_ip:
            ips_to_enrich.add(dst_ip)

        if not ips_to_enrich:
            continue

        combined_enrichment = {}
        for ip in ips_to_enrich:
            enrichment = build_enrichment_doc(ip)
            if enrichment.get("geo", {}).get("country_name") != "Private Network":
                combined_enrichment = enrichment
                break
            combined_enrichment = enrichment

        if dry_run:
            log.info(
                "[DRY RUN] Would enrich %s/%s with: %s",
                doc_index, doc_id, json.dumps(combined_enrichment, indent=2),
            )
        else:
            es.update(index=doc_index, id=doc_id, doc=combined_enrichment)
            log.info("Enriched %s/%s", doc_index, doc_id)

        enriched_count += 1

    log.info("Enrichment complete. Processed %d alerts.", enriched_count)
    return enriched_count


def main():
    parser = argparse.ArgumentParser(description="Enrich Elasticsearch alerts with threat intelligence")
    parser.add_argument("--index", default="logs-*", help="Elasticsearch index pattern to query")
    parser.add_argument("--minutes", type=int, default=60, help="Time window in minutes to look back")
    parser.add_argument("--dry-run", action="store_true", help="Print enrichment data without writing to ES")
    args = parser.parse_args()

    es = get_es_client()
    if not es.ping():
        log.error("Cannot connect to Elasticsearch at %s:%s", ES_HOST, ES_PORT)
        sys.exit(1)

    enrich_alerts(es, args.index, args.minutes, args.dry_run)


if __name__ == "__main__":
    main()
