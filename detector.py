import re
import time
from collections import defaultdict


# ═══════════════════════════════════════
#  PORT SCAN DETECTION (Stateful)
# ═══════════════════════════════════════

scan_tracker   = defaultdict(lambda: {"ports": set(), "first_seen": time.time()})
PORT_THRESHOLD = 15
TIME_WINDOW    = 5

# Cooldown tracker — prevents same alert firing repeatedly
alert_cooldown = {}
COOLDOWN_TIME  = 10  # seconds


def is_in_cooldown(src_ip, alert_type):
    """
    Prevents same alert from firing repeatedly.
    Once an alert fires, same IP + type is blocked for 10 seconds.
    """
    key = f"{src_ip}_{alert_type}"
    now = time.time()
    if key in alert_cooldown:
        if now - alert_cooldown[key] < COOLDOWN_TIME:
            return True  # still in cooldown
    alert_cooldown[key] = now
    return False


def detect_port_scan(src_ip, dest_port):
    """
    Tracks unique ports contacted per IP in 5 second window.
    Triggers alert if more than 15 unique ports detected.
    """
    now     = time.time()
    tracker = scan_tracker[src_ip]

    if now - tracker["first_seen"] > TIME_WINDOW:
        tracker["ports"]      = set()
        tracker["first_seen"] = now

    tracker["ports"].add(dest_port)

    if len(tracker["ports"]) > PORT_THRESHOLD:
        if is_in_cooldown(src_ip, "PORT_SCAN"):
            return False, None
        count = len(tracker["ports"])
        # Reset after alert
        tracker["ports"] = set()
        tracker["first_seen"] = now
        return True, f"PORT SCAN from {src_ip} — {count} unique ports in {TIME_WINDOW}s"

    return False, None


# ═══════════════════════════════════════
#  PAYLOAD DETECTION (DPI + Regex)
# ═══════════════════════════════════════

SIGNATURES = {
    "SQL_INJECTION": [
        re.compile(r"OR\s+1=1",       re.IGNORECASE),
        re.compile(r"UNION\s+SELECT",  re.IGNORECASE),
        re.compile(r"DROP\s+TABLE",    re.IGNORECASE),
        re.compile(r"INSERT\s+INTO",   re.IGNORECASE),
        re.compile(r"'\s*OR\s*'",      re.IGNORECASE),
        re.compile(r"--\s*$",          re.IGNORECASE),
    ],
    "XSS": [
        re.compile(r"<script.*?>",     re.IGNORECASE),
        re.compile(r"javascript\s*:",  re.IGNORECASE),
        re.compile(r"onerror\s*=",     re.IGNORECASE),
        re.compile(r"onload\s*=",      re.IGNORECASE),
        re.compile(r"<iframe.*?>",     re.IGNORECASE),
    ]
}


def detect_payload_threats(payload_bytes):
    """
    Scans payload bytes with regex signatures.
    Returns attack type and pattern matched.
    """
    if not payload_bytes:
        return False, None

    try:
        payload_text = payload_bytes.decode('utf-8', errors='ignore')
    except Exception:
        return False, None

    for attack_type, patterns in SIGNATURES.items():
        for pattern in patterns:
            if pattern.search(payload_text):
                return True, f"{attack_type} — pattern: '{pattern.pattern}'"

    return False, None


# ═══════════════════════════════════════
#  TCP STREAM REASSEMBLY
# ═══════════════════════════════════════

stream_buffer = defaultdict(bytes)
MAX_BUFFER    = 4096


def reassemble_and_inspect(src_ip, src_port, dest_port, payload):
    """
    Stitches TCP packets together then runs DPI.
    Catches attacks split across multiple packets.
    """
    if not payload:
        return False, None

    key = f"{src_ip}:{src_port}->{dest_port}"
    stream_buffer[key] += payload

    if len(stream_buffer[key]) > MAX_BUFFER:
        stream_buffer[key] = stream_buffer[key][-MAX_BUFFER:]

    detected, msg = detect_payload_threats(stream_buffer[key])

    if detected:
        if is_in_cooldown(src_ip, "PAYLOAD"):
            return False, None
        # Clear buffer after detection
        stream_buffer[key] = b''
        return True, msg

    return False, None
