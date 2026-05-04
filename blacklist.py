import time
import json
import os
import subprocess

BLACKLIST_FILE = "blacklist.json"
ALERT_LIMIT    = 3      # Block IP after 3 alerts
BLOCK_DURATION = 300    # Block for 5 minutes (seconds)

# { "ip": {"count": 0, "blocked_at": time, "blocked": False} }
ip_alerts = {}


def load_blacklist():
    """Load existing blacklist from file."""
    if os.path.isfile(BLACKLIST_FILE):
        with open(BLACKLIST_FILE, "r") as f:
            try:
                return json.load(f)
            except:
                return {}
    return {}


def save_blacklist(data):
    """Save blacklist to file."""
    with open(BLACKLIST_FILE, "w") as f:
        json.dump(data, f, indent=2)


def record_alert(src_ip):
    """
    Records each alert for an IP.
    If IP triggers 3+ alerts → blacklist it.
    Returns True if IP is now blacklisted.
    """
    global ip_alerts

    if src_ip not in ip_alerts:
        ip_alerts[src_ip] = {
            "count"     : 0,
            "blocked"   : False,
            "blocked_at": None
        }

    ip_alerts[src_ip]["count"] += 1

    # Check if already blocked
    if ip_alerts[src_ip]["blocked"]:
        return True, f"{src_ip} is BLACKLISTED"

    # Block if alert count exceeded
    if ip_alerts[src_ip]["count"] >= ALERT_LIMIT:
        ip_alerts[src_ip]["blocked"]    = True
        ip_alerts[src_ip]["blocked_at"] = time.time()

        print(f"\n[BLACKLIST] {src_ip} has been BLACKLISTED after {ALERT_LIMIT} alerts!")

        # Save to file
        blacklist = load_blacklist()
        blacklist[src_ip] = {
            "blocked_at" : time.strftime("%Y-%m-%d %H:%M:%S"),
            "alert_count": ip_alerts[src_ip]["count"],
            "reason"     : "Exceeded alert threshold"
        }
        save_blacklist(blacklist)

        # Auto block using iptables (optional - comment out if not needed)
        # try:
        #     subprocess.run(["iptables", "-A", "INPUT", "-s", src_ip, "-j", "DROP"])
        # except:
        #     pass

        return True, f"{src_ip} BLACKLISTED after {ALERT_LIMIT} alerts"

    return False, None


def is_blacklisted(src_ip):
    """Check if IP is currently blacklisted."""
    if src_ip not in ip_alerts:
        return False
    return ip_alerts[src_ip]["blocked"]


def get_blacklist():
    """Return current blacklist for dashboard."""
    return load_blacklist()
