import socket
import sys

from packet_capture import create_raw_socket, capture_packet
from parser         import parse_ethernet, parse_ip, parse_tcp
from detector       import detect_port_scan, reassemble_and_inspect
from ml_detector    import ml_analyze
from brute_force    import detect_brute_force
from dashboard      import start_dashboard, stats
from logger         import log_alert

INTERFACE = "lo"


def main():
    print("=" * 60)
    print("      NetSentry v2.0 — Hybrid NIDS + ML")
    print("      Group 61 | VIT Bhopal")
    print("=" * 60)
    print("[*] Press Ctrl+C to stop\n")

    # Start web dashboard
    start_dashboard()

    # Start raw socket
    try:
        sock = create_raw_socket(INTERFACE)
    except PermissionError:
        print("[ERROR] Run as root: sudo python3 main.py")
        sys.exit(1)
    except OSError as e:
        print(f"[ERROR] Interface '{INTERFACE}' not found: {e}")
        sys.exit(1)

    print("[ML] Collecting training data — need 50 packets...\n")

    packet_count = 0

    try:
        while True:

            # 1. Capture raw packet
            raw_data = capture_packet(sock)
            packet_count += 1
            stats["total_packets"] = packet_count

            # 2. Parse Ethernet
            eth_proto, ip_data = parse_ethernet(raw_data)
            if eth_proto != 2048:
                continue

            # 3. Parse IP
            src_ip, dest_ip, protocol, transport_data = parse_ip(ip_data)
            if src_ip is None or protocol != 6:
                continue

            # 4. Parse TCP
            src_port, dest_port, payload = parse_tcp(transport_data)
            if src_port is None:
                continue

            payload_size = len(payload)

            print(f"[*] Packets: {packet_count} | {src_ip}:{src_port} → {dest_ip}:{dest_port}", end="\r")

            # 5. Port Scan Detection
            scan_detected, scan_msg = detect_port_scan(src_ip, dest_port)
            if scan_detected:
                log_alert(src_ip, dest_ip, src_port, dest_port,
                          "PORT_SCAN", scan_msg)

            # 6. Brute Force Detection
            brute_detected, brute_msg = detect_brute_force(src_ip)
            if brute_detected:
                log_alert(src_ip, dest_ip, src_port, dest_port,
                          "BRUTE_FORCE", brute_msg)

            # 7. Payload Detection (SQLi/XSS)
            threat_detected, threat_msg = reassemble_and_inspect(
                src_ip, src_port, dest_port, payload
            )
            if threat_detected:
                log_alert(src_ip, dest_ip, src_port, dest_port,
                          "PAYLOAD_THREAT", threat_msg)

            # 8. ML Anomaly Detection
            ml_detected, ml_msg = ml_analyze(
                src_ip, dest_port, payload_size, src_port
            )
            if ml_detected:
                log_alert(src_ip, dest_ip, src_port, dest_port,
                          "ML_ANOMALY", ml_msg)

    except KeyboardInterrupt:
        print(f"\n\n[*] Stopped. Packets captured: {packet_count}")
        print(f"[*] Alerts saved to alerts.csv and alerts.json")


if __name__ == "__main__":
    main()
