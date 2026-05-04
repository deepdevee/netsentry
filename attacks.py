import socket
import sys
import time

def send_xss():
    print("\n[*] Sending XSS Attack...")
    s = socket.socket()
    s.connect(('127.0.0.1', 80))
    payload = b'GET /?q=<script>alert(1)</script> HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n'
    s.send(payload)
    s.close()
    print("[*] XSS Attack Sent!")


def send_sqli():
    print("\n[*] Sending SQL Injection Attack...")
    s = socket.socket()
    s.connect(('127.0.0.1', 80))
    payload = b"GET /?id=' OR 1=1 -- HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n"
    s.send(payload)
    s.close()
    print("[*] SQL Injection Sent!")


def send_ml_anomaly():
    print("\n[*] Sending ML Anomaly Attack (large payload)...")
    s = socket.socket()
    s.connect(('127.0.0.1', 80))
    payload = b'GET /' + b'A' * 2000 + b' HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n'
    s.send(payload)
    s.close()
    print("[*] ML Anomaly Attack Sent!")


def send_brute_force():
    print("\n[*] Sending Brute Force Attack (25 rapid requests)...")
    for i in range(25):
        s = socket.socket()
        s.connect(('127.0.0.1', 80))
        s.send(b'GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n')
        s.close()
    print("[*] Brute Force Attack Sent!")


def train_ml():
    print("\n[*] Generating normal traffic for ML training...")
    for i in range(20):
        s = socket.socket()
        s.connect(('127.0.0.1', 80))
        s.send(b'GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n')
        s.close()
        time.sleep(0.5)   # slow requests = not brute force
    print("[*] Normal traffic done!")


# ── Menu ──
print("=" * 40)
print("  NetSentry Attack Simulator")
print("=" * 40)
print("1. Train ML (normal traffic)")
print("2. XSS Attack")
print("3. SQL Injection")
print("4. Brute Force")
print("5. ML Anomaly")
print("6. Run ALL attacks")
print("=" * 40)

choice = input("Enter choice (1-6): ").strip()

if choice == "1":
    train_ml()
elif choice == "2":
    send_xss()
elif choice == "3":
    send_sqli()
elif choice == "4":
    send_brute_force()
elif choice == "5":
    send_ml_anomaly()
elif choice == "6":
    train_ml()
    print("\n[*] Waiting for ML to train...")
    time.sleep(3)
    send_xss()
    time.sleep(2)
    send_sqli()
    time.sleep(2)
    send_brute_force()
    time.sleep(2)
    send_ml_anomaly()
    print("\n[*] All attacks completed!")
else:
    print("Invalid choice")
