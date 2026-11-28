
"""
AI-IPS Configuration
"""

from pathlib import Path

# Project directories
PROJECT_ROOT = Path(__file__).resolve().parent.parent
LOG_DIR = PROJECT_ROOT / "logs"

# Create log directory if missing
LOG_DIR.mkdir(parents=True, exist_ok=True)

# Packet analyzer settings
DEFAULT_PACKET_COUNT = 0  # 0 means continuous capture
DEFAULT_BPF_FILTER = "ip"
PACKET_LOG_ENABLED_BY_DEFAULT = False

# Security settings
MONITORING_MODE = True
AUTO_BLOCK_ENABLED = False

# Logging
PACKET_LOG_FILE = LOG_DIR / "network_traffic.jsonl"
