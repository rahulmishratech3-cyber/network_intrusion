"""
NIDS-Nexus Enterprise — Anomaly Detection Engine
Multi-layer behavioral anomaly detection with 9 named threat categories.
Uses Isolation Forest (ML) + stateful per-IP tracking for precision.
"""

import time
import math
import threading
import collections
import numpy as np

try:
    from sklearn.ensemble import IsolationForest
    from sklearn.svm import OneClassSVM
    from sklearn.neighbors import LocalOutlierFactor
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False

from config import AUTO_BLOCK_CRITICAL, ML_MODEL_TYPE, ML_CONTAMINATION


# ─────────────────────────────────────────────────────────────────────────────
#  Per-IP Behavioral State Tracker
# ─────────────────────────────────────────────────────────────────────────────

class _IPTracker:
    """Tracks per-IP behavioral state for stateful anomaly detection."""

    def __init__(self):
        self._lock = threading.Lock()

        # DoS/DDoS flood: packet count per 10s window
        self._pkt_counts:   dict = collections.defaultdict(list)     # ip -> [timestamps]

        # Port scan: distinct destination ports touched
        self._port_map:     dict = collections.defaultdict(dict)     # ip -> {port: first_seen}

        # Brute force: connection attempts on auth ports (22, 3389, 21, 23)
        self._auth_attempts: dict = collections.defaultdict(list)    # ip:port -> [timestamps]

        # C2 Beaconing: inter-arrival time variance per IP
        self._iat_history:  dict = collections.defaultdict(list)     # ip -> [IAT ms]

        # Data exfil: cumulative outbound bytes per 60s window
        self._bytes_out:    dict = collections.defaultdict(list)     # ip -> [(timestamp, bytes)]

        # Slow Loris: SYN-without-ACK counter
        self._syn_counts:   dict = collections.defaultdict(list)     # ip -> [timestamps]

        # Cleanup counter
        self._cleanup_tick = 0

    def _purge_old(self, store: list, window: float, now: float) -> list:
        """Remove entries older than `window` seconds."""
        return [t for t in store if now - (t if isinstance(t, float) else t[0]) < window]

    def maybe_cleanup(self, now: float):
        """Periodic lightweight cleanup every 500 calls."""
        self._cleanup_tick += 1
        if self._cleanup_tick % 500 != 0:
            return
        with self._lock:
            for ip in list(self._pkt_counts):
                self._pkt_counts[ip] = self._purge_old(self._pkt_counts[ip], 10, now)
            for ip in list(self._bytes_out):
                self._bytes_out[ip] = self._purge_old(self._bytes_out[ip], 60, now)
            for ip in list(self._syn_counts):
                self._syn_counts[ip] = self._purge_old(self._syn_counts[ip], 30, now)
            # Port map: keep only ports touched in last 30s
            for ip in list(self._port_map):
                self._port_map[ip] = {
                    p: t for p, t in self._port_map[ip].items() if now - t < 30
                }

    # ── Individual Detectors ──────────────────────────────────────────────────

    def check_dos_flood(self, ip: str, now: float) -> tuple[bool, str, str]:
        """DoS/DDoS: >200 packets from same IP in 10 seconds."""
        with self._lock:
            self._pkt_counts[ip].append(now)
            self._pkt_counts[ip] = self._purge_old(self._pkt_counts[ip], 10, now)
            count = len(self._pkt_counts[ip])
        if count > 200:
            return (True,
                    f"DoS/DDoS Flood: {count} packets in 10s from {ip}",
                    "CRITICAL")
        return False, "", ""

    def check_port_scan(self, ip: str, dst_port, now: float) -> tuple[bool, str, str]:
        """Port Scan: same IP hits >15 distinct ports in 30 seconds."""
        if dst_port is None:
            return False, "", ""
        with self._lock:
            self._port_map[ip][int(dst_port)] = now
            # Purge stale entries
            self._port_map[ip] = {
                p: t for p, t in self._port_map[ip].items() if now - t < 30
            }
            count = len(self._port_map[ip])
        if count > 15:
            return (True,
                    f"Port Scan: {count} distinct ports probed from {ip} in 30s",
                    "HIGH")
        return False, "", ""

    AUTH_PORTS = {22, 21, 23, 3389, 5900, 5901, 3306, 1433, 6379}

    def check_brute_force(self, ip: str, dst_port, now: float) -> tuple[bool, str, str]:
        """Brute Force: >10 connection attempts to an auth port in 60 seconds."""
        if dst_port is None or int(dst_port) not in self.AUTH_PORTS:
            return False, "", ""
        key = f"{ip}:{dst_port}"
        with self._lock:
            self._auth_attempts[key].append(now)
            self._auth_attempts[key] = self._purge_old(
                self._auth_attempts[key], 60, now
            )
            count = len(self._auth_attempts[key])
        if count > 10:
            return (True,
                    f"Brute Force: {count} attempts on port {dst_port} from {ip} in 60s",
                    "HIGH")
        return False, "", ""

    def check_beaconing(self, ip: str, iat_ms: float) -> tuple[bool, str, str]:
        """C2 Beaconing: IAT variance <5ms over 10+ samples (machine-precise timing)."""
        with self._lock:
            self._iat_history[ip].append(iat_ms)
            if len(self._iat_history[ip]) > 30:
                self._iat_history[ip] = self._iat_history[ip][-30:]
            history = list(self._iat_history[ip])

        if len(history) >= 10:
            variance = np.var(history)
            if variance < 25:  # <5ms std dev = suspiciously regular
                return (True,
                        f"C2 Beaconing: suspiciously regular IAT variance={variance:.2f}ms² from {ip}",
                        "HIGH")
        return False, "", ""

    def check_exfiltration(self, ip: str, pkt_size: int, now: float
                           ) -> tuple[bool, str, str]:
        """Data Exfiltration: total outbound bytes from one IP >10MB in 60s."""
        with self._lock:
            self._bytes_out[ip].append((now, pkt_size))
            self._bytes_out[ip] = self._purge_old(self._bytes_out[ip], 60, now)
            total = sum(b for _, b in self._bytes_out[ip])
        if total > 10_000_000:  # 10MB
            return (True,
                    f"Data Exfiltration: {total // 1024}KB outbound from {ip} in 60s",
                    "CRITICAL")
        return False, "", ""

    def check_slow_loris(self, ip: str, tcp_flags, now: float) -> tuple[bool, str, str]:
        """Slow Loris: many SYN packets without ACK from same IP in 30s (>25)."""
        if tcp_flags is None:
            return False, "", ""
        # SYN flag = 0x02, ACK flag = 0x10; SYN-only = 2
        if (tcp_flags & 0x12) == 0x02:  # SYN set, ACK not set
            with self._lock:
                self._syn_counts[ip].append(now)
                self._syn_counts[ip] = self._purge_old(
                    self._syn_counts[ip], 30, now
                )
                count = len(self._syn_counts[ip])
            if count > 25:
                return (True,
                        f"Slow Loris/SYN Flood: {count} half-open connections from {ip}",
                        "HIGH")
        return False, "", ""


# ─────────────────────────────────────────────────────────────────────────────
#  Anomaly Engine
# ─────────────────────────────────────────────────────────────────────────────

def _shannon_entropy(payload: bytes) -> float:
    """Calculate Shannon entropy of payload bytes (0–8 range)."""
    if not payload:
        return 0.0
    freq = collections.Counter(payload)
    length = len(payload)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in freq.values()
    )


TCP_ONLY_PORTS = {80, 443, 22, 25, 110, 143, 993, 995, 587}


class AnomalyEngine:

    def __init__(self):
        self._tracker   = _IPTracker()
        self._last_time: dict = {}       # ip -> last packet time
        self._global_last = time.time()  # fallback for IAT

        self.model_type = ML_MODEL_TYPE
        self.contamination = ML_CONTAMINATION
        self.is_trained = False
        self._lock = threading.Lock()

        if HAS_SKLEARN:
            self.model = self._create_model(self.model_type, self.contamination)
            threading.Thread(target=self._train_model, daemon=True).start()
        else:
            print("[ANOM] scikit-learn unavailable — running stateful detectors only.")

    def _create_model(self, model_type: str, contamination: float):
        if model_type == "one_class_svm":
            return OneClassSVM(nu=min(max(contamination, 0.001), 0.5), kernel="rbf", gamma="scale")
        elif model_type == "local_outlier_factor":
            return LocalOutlierFactor(n_neighbors=20, contamination=contamination, novelty=True)
        else:  # default isolation_forest
            return IsolationForest(contamination=contamination, random_state=42)

    def update_tuning(self, model_type: str = None, contamination: float = None):
        """Update active ML model type / contamination and trigger retraining."""
        if not HAS_SKLEARN:
            return False
        with self._lock:
            if model_type:
                self.model_type = model_type
            if contamination is not None:
                self.contamination = float(contamination)
            self.model = self._create_model(self.model_type, self.contamination)
            self.is_trained = False
        threading.Thread(target=self._train_model, daemon=True).start()
        return True

    def _train_model(self):
        """Async training on KDD Cup 99 (6-feature expanded vector)."""
        try:
            print(f"[ANOM] Downloading KDD Cup 99 dataset for ML model ({self.model_type}, contamination={self.contamination})...")
            from sklearn.datasets import fetch_kddcup99
            kdd = fetch_kddcup99(subset="SA", percent10=True, as_frame=False)
            X = kdd.data

            # KDD col layout: 0=duration, 1=protocol_type(str), 2=service(str),
            # 3=flag(str), 4=src_bytes, 5=dst_bytes, 6=land, 7=wrong_fragment, 8=urgent
            # Use ONLY numeric cols — skip 1,2,3 which are byte-strings like b'http'
            features = X[:, [0, 4, 5, 6, 7, 8]].astype(float)

            # Normalize
            from sklearn.preprocessing import StandardScaler
            scaler = StandardScaler()
            features = scaler.fit_transform(features)
            self._scaler = scaler

            self.model.fit(features)
            self.is_trained = True
            print(f"[ANOM] ML model ({self.model_type}) trained on {features.shape[0]} samples (6 features).")
        except Exception as e:
            print(f"[ANOM] KDD training failed: {e}. Using fallback.")
            # Fallback: random plausible data
            fallback = np.random.uniform(0, 1, size=(5000, 6))
            self._scaler = None
            self.model.fit(fallback)
            self.is_trained = True

    # ── Main Analysis Entry Point ─────────────────────────────────────────────

    def analyze(self, packet_info: dict) -> tuple[bool, str, str, str]:
        """
        Runs all 9 anomaly detectors against the packet.
        Returns: (is_threat, description, category, severity)
        """
        now      = time.time()
        src_ip   = packet_info.get("src_ip", "unknown")
        pkt_size = packet_info.get("size", 0)
        protocol = packet_info.get("protocol", 0)
        dst_port = packet_info.get("dst_port")
        src_port = packet_info.get("src_port")
        payload  = packet_info.get("payload", b"")
        tcp_flags= packet_info.get("tcp_flags")

        # Inter-arrival time for this IP
        last = self._last_time.get(src_ip, now)
        iat_ms = (now - last) * 1000
        self._last_time[src_ip] = now

        self._tracker.maybe_cleanup(now)

        # ── Detector 1: DoS/DDoS Flood ────────────────────────────────────────
        ok, desc, sev = self._tracker.check_dos_flood(src_ip, now)
        if ok:
            return True, desc, "DoS/DDoS Flood", sev

        # ── Detector 2: Port Scan ─────────────────────────────────────────────
        ok, desc, sev = self._tracker.check_port_scan(src_ip, dst_port, now)
        if ok:
            return True, desc, "Port Scan", sev

        # ── Detector 3: Brute Force ───────────────────────────────────────────
        ok, desc, sev = self._tracker.check_brute_force(src_ip, dst_port, now)
        if ok:
            return True, desc, "Brute Force", sev

        # ── Detector 4: C2 Beaconing ──────────────────────────────────────────
        ok, desc, sev = self._tracker.check_beaconing(src_ip, iat_ms)
        if ok:
            return True, desc, "C2 Beaconing", sev

        # ── Detector 5: Data Exfiltration ─────────────────────────────────────
        ok, desc, sev = self._tracker.check_exfiltration(src_ip, pkt_size, now)
        if ok:
            return True, desc, "Data Exfiltration", sev

        # ── Detector 6: Slow Loris / SYN Flood ───────────────────────────────
        ok, desc, sev = self._tracker.check_slow_loris(src_ip, tcp_flags, now)
        if ok:
            return True, desc, "Slow Loris / SYN Flood", sev

        # ── Detector 7: Payload Entropy Anomaly ───────────────────────────────
        entropy = _shannon_entropy(payload)
        if entropy > 7.5 and len(payload) > 100:
            return (True,
                    f"High-entropy payload ({entropy:.2f} bits/byte) — possible encrypted C2 or exfil from {src_ip}",
                    "Payload Entropy Anomaly",
                    "MEDIUM")

        # ── Detector 8: Protocol Abuse ────────────────────────────────────────
        if (protocol == 17 and  # UDP
                dst_port is not None and
                int(dst_port) in TCP_ONLY_PORTS):
            return (True,
                    f"Protocol Abuse: UDP traffic on TCP-only port {dst_port} from {src_ip}",
                    "Protocol Abuse",
                    "MEDIUM")

        # ── Detector 9: Large Packet Bombing ──────────────────────────────────
        if pkt_size > 8000:
            return (True,
                    f"Large Packet Bomb: {pkt_size}B packet from {src_ip} (possible DoS/fragmentation)",
                    "Large Packet Bombing",
                    "HIGH")

        # ── ML Neural Anomaly (if trained) ───────────────────────────────────
        if HAS_SKLEARN and self.is_trained:
            src_port_val = int(src_port) if src_port else 0
            is_ephemeral = 1 if src_port_val > 49151 else 0
            features_vec = np.array([[
                pkt_size,
                iat_ms,
                int(dst_port) if dst_port else 0,
                protocol,
                is_ephemeral,
                entropy
            ]])

            try:
                if hasattr(self, "_scaler") and self._scaler is not None:
                    features_vec = self._scaler.transform(features_vec)

                prediction = self.model.predict(features_vec)[0]
                if hasattr(self.model, "score_samples"):
                    score = self.model.score_samples(features_vec)[0]
                elif hasattr(self.model, "decision_function"):
                    score = self.model.decision_function(features_vec)[0]
                else:
                    score = -1.0 if prediction == -1 else 0.0

                if prediction == -1:
                    return (True,
                            f"ML Neural Anomaly [{self.model_type}] (score={score:.3f}): unusual profile from {src_ip} "
                            f"[Size:{pkt_size}B, IAT:{iat_ms:.1f}ms, Entropy:{entropy:.2f}]",
                            "ML Neural Anomaly",
                            "HIGH" if score < -0.5 else "MEDIUM")
            except Exception:
                pass

        # ── Fallback: primitive size check (model not ready) ──────────────────
        if not self.is_trained and pkt_size > 5000:
            return (True,
                    f"Primitive fallback: oversized packet {pkt_size}B from {src_ip}",
                    "Large Packet",
                    "MEDIUM")

        return False, "", "", ""

