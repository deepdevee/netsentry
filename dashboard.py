from flask import Flask, jsonify, render_template
import json
import os
import threading

app = Flask(__name__)

# Shared stats (updated by main.py)
stats = {
    "total_packets" : 0,
    "total_alerts"  : 0,
    "sql_injection" : 0,
    "xss"           : 0,
    "port_scan"     : 0,
    "brute_force"   : 0,
    "ml_anomalies"  : 0,
    "blacklisted_count": 0
}

ALERTS_FILE    = "alerts.json"
BLACKLIST_FILE = "blacklist.json"


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/api/stats')
def get_stats():
    return jsonify(stats)


@app.route('/api/alerts')
def get_alerts():
    if os.path.isfile(ALERTS_FILE):
        with open(ALERTS_FILE, "r") as f:
            try:
                return jsonify(json.load(f))
            except:
                return jsonify([])
    return jsonify([])


@app.route('/api/blacklist')
def get_blacklist():
    if os.path.isfile(BLACKLIST_FILE):
        with open(BLACKLIST_FILE, "r") as f:
            try:
                return jsonify(json.load(f))
            except:
                return jsonify({})
    return jsonify({})


def run_dashboard():
    """Run Flask dashboard in background thread."""
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False,
        use_reloader=False
    )


def start_dashboard():
    """Start dashboard in a separate thread."""
    t = threading.Thread(target=run_dashboard, daemon=True)
    t.start()
    print("[*] Dashboard running at http://127.0.0.1:5000")
