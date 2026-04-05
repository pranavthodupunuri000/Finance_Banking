"""
SIEM Integration — Elasticsearch / ELK Stack
Syncs MongoDB threat indicators into Elasticsearch for Kibana visualization.
"""
from elasticsearch import Elasticsearch, helpers
from loguru import logger
from datetime import datetime
import config
from database import get_indicators_collection, get_logs_collection


def get_es_client() -> Elasticsearch:
    return Elasticsearch(config.ES_HOST)


def ensure_index(es: Elasticsearch, index: str, mapping: dict):
    """Create index with mapping if it doesn't exist."""
    if not es.indices.exists(index=index):
        es.indices.create(index=index, body={"mappings": mapping})
        logger.info(f"Created Elasticsearch index: {index}")


INDICATORS_MAPPING = {
    "properties": {
        "value":       {"type": "keyword"},
        "type":        {"type": "keyword"},
        "source":      {"type": "keyword"},
        "risk_score":  {"type": "integer"},
        "tags":        {"type": "keyword"},
        "threat":      {"type": "text"},
        "blocked":     {"type": "boolean"},
        "first_seen":  {"type": "date"},
        "last_seen":   {"type": "date"},
        "seen_count":  {"type": "integer"},
    }
}

LOGS_MAPPING = {
    "properties": {
        "action":      {"type": "keyword"},
        "value":       {"type": "keyword"},
        "type":        {"type": "keyword"},
        "rule_id":     {"type": "keyword"},
        "analyst":     {"type": "keyword"},
        "timestamp":   {"type": "date"},
        "reason":      {"type": "text"},
    }
}


def sync_indicators_to_es():
    """Bulk sync all indicators from MongoDB to Elasticsearch."""
    es = get_es_client()
    ensure_index(es, config.ES_INDEX_INDICATORS, INDICATORS_MAPPING)

    col = get_indicators_collection()
    indicators = list(col.find({}, {"_id": 0}))

    if not indicators:
        logger.info("No indicators to sync to Elasticsearch")
        return 0

    def generate_actions():
        for ind in indicators:
            # Convert datetime objects to ISO strings
            for field in ("first_seen", "last_seen", "blocked_at", "unblocked_at"):
                if isinstance(ind.get(field), datetime):
                    ind[field] = ind[field].isoformat()
            yield {
                "_index": config.ES_INDEX_INDICATORS,
                "_id": f"{ind['type']}:{ind['value']}",
                "_source": ind,
            }

    success, errors = helpers.bulk(es, generate_actions(), raise_on_error=False)
    logger.info(f"ES sync: {success} indicators indexed, {len(errors)} errors")
    return success


def sync_logs_to_es():
    """Sync enforcement logs from MongoDB to Elasticsearch."""
    es = get_es_client()
    ensure_index(es, config.ES_INDEX_LOGS, LOGS_MAPPING)

    col = get_logs_collection()
    logs = list(col.find({}, {"_id": 0}))

    if not logs:
        return 0

    def generate_actions():
        for log in logs:
            if isinstance(log.get("timestamp"), datetime):
                log["timestamp"] = log["timestamp"].isoformat()
            yield {
                "_index": config.ES_INDEX_LOGS,
                "_source": log,
            }

    success, errors = helpers.bulk(es, generate_actions(), raise_on_error=False)
    logger.info(f"ES log sync: {success} logs indexed")
    return success


def run():
    logger.info("Starting SIEM sync to Elasticsearch...")
    try:
        i = sync_indicators_to_es()
        l = sync_logs_to_es()
        logger.info(f"SIEM sync complete: {i} indicators, {l} logs")
    except Exception as e:
        logger.error(f"SIEM sync failed: {e}")


if __name__ == "__main__":
    run()
