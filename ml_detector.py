import numpy as np
from sklearn.ensemble import IsolationForest
from collections import defaultdict
import time

traffic_history  = defaultdict(list)
packet_times     = defaultdict(list)

# Cooldown — only alert once per IP per 30 seconds
ml_alerted_ips   = {}
ML_COOLDOWN      = 30  # seconds


def extract_features(src_ip, dest_port, payload_size, src_port):
    """
    Extracts 8 numeric features from packet for ML model.
    """
    now = time.time()

    packet_times[src_ip].append(now)
    packet_times[src_ip] = [
        t for t in packet_times[src_ip]
        if now - t < 10
    ]

    traffic_history[src_ip].append({
        "port" : dest_port,
        "size" : payload_size,
        "time" : now
    })
    traffic_history[src_ip] = traffic_history[src_ip][-50:]

    history         = traffic_history[src_ip]
    packets_per_sec = len(packet_times[src_ip]) / 10.0
    unique_ports    = len(set(h["port"] for h in history))
    avg_size        = np.mean([h["size"] for h in history])
    max_size        = max([h["size"] for h in history])
    min_size        = min([h["size"] for h in history])

    return [
        payload_size,
        dest_port,
        packets_per_sec,
        unique_ports,
        avg_size,
        max_size,
        min_size,
        src_port
    ]


class AnomalyDetector:
    def __init__(self):
        self.model         = IsolationForest(
            contamination  = 0.05,   # reduced from 0.1 to 0.05
            random_state   = 42,
            n_estimators   = 100
        )
        self.trained       = False
        self.training_data = []
        self.MIN_SAMPLES   = 50

    def add_training_sample(self, features):
        self.training_data.append(features)
        if len(self.training_data) >= self.MIN_SAMPLES and not self.trained:
            self.train()

    def train(self):
        X = np.array(self.training_data)
        self.model.fit(X)
        self.trained = True
        print(f"\n[ML] Model trained on {len(self.training_data)} packets!")
        print(f"[ML] Now detecting anomalies...\n")

    def predict(self, features):
        if not self.trained:
            return False, None

        X      = np.array([features])
        result = self.model.predict(X)[0]
        score  = self.model.score_samples(X)[0]

        # Stricter threshold — only flag very strong anomalies
        if result == -1 and score < -0.3:
            severity = "HIGH" if score < -0.5 else "MEDIUM"
            return True, f"ML ANOMALY detected (severity: {severity}, score: {score:.3f})"

        return False, None


detector = AnomalyDetector()


def ml_analyze(src_ip, dest_port, payload_size, src_port):
    """
    Main ML detection function.
    Only alerts once per IP per 30 seconds.
    """
    features = extract_features(src_ip, dest_port, payload_size, src_port)

    if not detector.trained:
        detector.add_training_sample(features)
        remaining = detector.MIN_SAMPLES - len(detector.training_data)
        if remaining > 0:
            print(f"[ML] Training... {remaining} more packets needed", end="\r")
        return False, None

    detected, msg = detector.predict(features)

    if detected:
        now = time.time()
        # Check cooldown
        if src_ip in ml_alerted_ips:
            if now - ml_alerted_ips[src_ip] < ML_COOLDOWN:
                return False, None
        ml_alerted_ips[src_ip] = now
        return True, msg

    return False, None
