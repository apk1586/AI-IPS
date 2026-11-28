
"""
AI-IPS Security Event Logger
"""

import json
from datetime import datetime, timezone

from backend.config import LOG_DIR
from backend.logging_utils import jsonl_logger

ALERT_FILE = LOG_DIR / "security_alerts.jsonl"
logger = jsonl_logger("AI_IPS.Security", ALERT_FILE)


def log_alert(event):
    """Write a structured security alert."""

    event["alert_timestamp"] = datetime.now(
        timezone.utc
    ).isoformat()

    logger.info(
        json.dumps(event, ensure_ascii=False)
    )

    return event
