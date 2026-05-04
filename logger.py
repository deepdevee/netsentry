import csv
import json
import time
import os
from dashboard import stats

CSV_FILE  = "alerts.csv"
JSON_FILE = "alerts.json"


def log_alert(src_ip, dest_ip, src_port, dest_port, alert_type, message):
    """
    When attack detected:
    1. Print to terminal
    2. Save to CSV
    3. Save to JSON
    4. Update dashboard stats
    """
    alert = {
        "timestamp"  : time.strftime("%Y-%m-%d %H:%M:%S"),
        "src_ip"     : src_ip,
        "dest_ip"    : dest_ip,
        "src_port"   : str(src_port),
        "dest_port"  : str(dest_port),
        "alert_type" : alert_type,
        "message"    : message
    }

    # ── Print to terminal ──
    print(f"\n{'='*60}")
    print(f"  !! ALERT: {alert_type}")
    print(f"  Time   : {alert['timestamp']}")
    print(f"  From   : {src_ip}:{src_port}")
    print(f"  To     : {dest_ip}:{dest_port}")
    print(f"  Detail : {message}")
    print(f"{'='*60}\n")

    # ── Update dashboard stats ──
    stats["total_alerts"] += 1

    # Check message AND alert_type for proper categorization
    msg_upper  = message.upper()
    type_upper = alert_type.upper()

    if "SQL_INJECTION" in msg_upper or "SQL" in msg_upper:
        stats["sql_injection"] += 1
        print(f"[DEBUG STATS] SQL count is now: {stats['sql_injection']}")
    elif "XSS" in msg_upper:
        stats["xss"] += 1
        print(f"[DEBUG STATS] XSS count is now: {stats['xss']}")
    elif "PORT_SCAN" in type_upper or "PORT SCAN" in msg_upper:
        stats["port_scan"] += 1
        print(f"[DEBUG STATS] Port scan count is now: {stats['port_scan']}")
    elif "BRUTE_FORCE" in type_upper or "BRUTE FORCE" in msg_upper:
        stats["brute_force"] += 1
        print(f"[DEBUG STATS] Brute force count is now: {stats['brute_force']}")
    elif "ML_ANOMALY" in type_upper or "ML ANOMALY" in msg_upper:
        stats["ml_anomalies"] += 1
        print(f"[DEBUG STATS] ML count is now: {stats['ml_anomalies']}")

    # ── Save to CSV ──
    file_exists = os.path.isfile(CSV_FILE)
    with open(CSV_FILE, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=alert.keys())
        if not file_exists:
            writer.writeheader()
        writer.writerow(alert)

    # ── Save to JSON ──
    existing = []
    if os.path.isfile(JSON_FILE):
        with open(JSON_FILE, "r") as f:
            try:
                existing = json.load(f)
            except:
                existing = []
    existing.append(alert)
    with open(JSON_FILE, "w") as f:
        json.dump(existing, f, indent=2)
