
"""
AI-IPS Detection Rules

Thresholds are initial lab defaults.
Tune them against your normal network traffic.
"""

# Detection window durations in seconds

PORT_SCAN_WINDOW = 10
UDP_PORT_SCAN_WINDOW = 10
SYN_WINDOW = 5
AUTH_WINDOW = 60

# Detection thresholds

PORT_SCAN_THRESHOLD = 20
UDP_PORT_SCAN_THRESHOLD = 20
SYN_FLOOD_THRESHOLD = 30
AUTH_ATTEMPT_THRESHOLD = 8

# Common authentication service ports
AUTH_PORTS = {
    21,    # FTP
    22,    # SSH
    23,    # Telnet
    25,    # SMTP
    110,   # POP3
    143,   # IMAP
    3389,  # RDP
    3306,  # MySQL
    5432,  # PostgreSQL
}

# Risk scores
RISK_SCORES = {
    "PORT_SCAN": 65,
    "UDP_PORT_SCAN": 65,
    "SYN_FLOOD": 85,
    "AUTH_CONNECTION_BURST": 55,
}

# Alert suppression interval
ALERT_COOLDOWN = 30
