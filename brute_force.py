import time
from collections import defaultdict

request_tracker  = defaultdict(list)
alerted_ips      = {}

BRUTE_THRESHOLD  = 20
TIME_WINDOW      = 3
ALERT_COOLDOWN   = 30  # seconds before same IP can alert again


def detect_brute_force(src_ip):
    """
    Detects brute force attacks.
    Only alerts ONCE per IP per 30 seconds.
    """
    now = time.time()

    # Check cooldown first
    if src_ip in alerted_ips:
        if now - alerted_ips[src_ip] < ALERT_COOLDOWN:
            return False, None

    request_tracker[src_ip].append(now)

    # Keep only requests within time window
    request_tracker[src_ip] = [
        t for t in request_tracker[src_ip]
        if now - t < TIME_WINDOW
    ]

    count = len(request_tracker[src_ip])

    if count >= BRUTE_THRESHOLD:
        # Set cooldown and clear tracker
        alerted_ips[src_ip]      = now
        request_tracker[src_ip]  = []
        return True, f"BRUTE FORCE from {src_ip} — {count} requests in {TIME_WINDOW}s"

    return False, None
