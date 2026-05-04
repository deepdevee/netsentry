# NetSentry — Hybrid Network Intrusion Detection System

![Python](https://img.shields.io/badge/Python-3.13-blue)
![Flask](https://img.shields.io/badge/Flask-3.0-green)
![ML](https://img.shields.io/badge/ML-Isolation%20Forest-orange)
![License](https://img.shields.io/badge/License-MIT-yellow)

A real-time hybrid Network Intrusion Detection System (NIDS)
built from scratch in Python without high-level packet
analysis libraries.

## Features
- Raw packet capture using Python raw sockets (no Scapy)
- Manual binary parsing of Ethernet, IP, TCP headers
- SQL Injection detection using Deep Packet Inspection
- XSS detection in HTTP payloads
- Port Scan detection using stateful heuristic analysis
- Brute Force detection using rate limiting
- TCP Stream Reassembly for split-packet attacks
- Machine Learning anomaly detection (Isolation Forest)
- Real-time Flask web dashboard
- IP Blacklisting with persistence
- Alert logging to CSV and JSON

## Tech Stack
- Python 3.13
- Flask (web dashboard)
- scikit-learn (Isolation Forest ML)
- numpy (feature extraction)
- Chart.js (frontend visualization)

## Project Structure
netsentry/
├── main.py              # Entry point
├── packet_capture.py    # Raw socket capture
├── parser.py            # Binary packet parsing
├── detector.py          # SQLi, XSS, Port Scan
├── ml_detector.py       # ML anomaly detection
├── brute_force.py       # Brute force detection
├── blacklist.py         # IP blacklisting
├── logger.py            # Alert logging
├── dashboard.py         # Flask backend
├── config.py            # Configuration
├── attacks.py           # Attack simulator
└── templates/
    └── index.html       # Dashboard frontend

## Installation
# Clone the repo
git clone https://github.com/yourusername/netsentry.git
cd netsentry

# Install dependencies
pip install -r requirements.txt

## Usage
# Terminal 1 — Start NetSentry (requires root)
sudo python3 main.py

# Terminal 2 — Start web server for testing
sudo python3 -m http.server 80

# Terminal 3 — Run attack simulator
python3 attacks.py

# Open dashboard
http://127.0.0.1:5000

## Detection Methods
| Method | Type | Detects |
|--------|------|---------|
| Regex DPI | Signature | SQLi, XSS |
| Stateful Tracking | Heuristic | Port Scan |
| Rate Limiting | Heuristic | Brute Force |
| Isolation Forest | ML Anomaly | Unknown attacks |

## Team
- Deep Deshmukh — System Integration
- Shagun Singh — Packet Capture & Parsing
- J Shivya Rao — Detection Engine
- Pragya Kochar — Machine Learning
- Prince Bhandari — Logging & Dashboard

## Institution
VIT Bhopal | SCAI Department
Guided by Dr. Ajay Kumar Phulre

## License
MIT License
