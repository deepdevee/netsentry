# ── Network Settings ──
INTERFACE        = "lo"       # Network interface to monitor

# ── Port Scan Settings ──
PORT_THRESHOLD   = 15         # Unique ports before alert
PORT_TIME_WINDOW = 5          # Seconds for port scan window

# ── Brute Force Settings ──
BRUTE_THRESHOLD  = 20         # Requests before alert
BRUTE_WINDOW     = 3          # Seconds for brute force window
BRUTE_COOLDOWN   = 30         # Seconds before re-alert

# ── ML Settings ──
ML_MIN_SAMPLES   = 50         # Packets needed to train
ML_CONTAMINATION = 0.05       # Expected anomaly rate
ML_THRESHOLD     = -0.3       # Anomaly score threshold
ML_COOLDOWN      = 30         # Seconds before re-alert

# ── Blacklist Settings ──
ALERT_LIMIT      = 3          # Alerts before blacklist
BLOCK_DURATION   = 300        # Seconds to block IP

# ── Dashboard Settings ──
DASHBOARD_HOST   = "0.0.0.0"
DASHBOARD_PORT   = 5000

# ── File Paths ──
CSV_FILE         = "alerts.csv"
JSON_FILE        = "alerts.json"
BLACKLIST_FILE   = "blacklist.json"
