"""
NIDS-Nexus Enterprise — Core Application Server
Flask-SocketIO backend with JWT authentication, REST API, SQLite persistence,
auto-response policies, and real-time WebSocket dashboard.
"""

import sys
import threading
import queue
import time
import os
import platform
import collections
from datetime import timedelta
from io import StringIO


from functools import wraps
from flask import Flask, jsonify, request, Response, send_from_directory
from flask_cors import CORS
from flask_socketio import SocketIO
from flask_jwt_extended import (
    JWTManager, create_access_token,
    jwt_required, get_jwt_identity, get_jwt, verify_jwt_in_request
)
from scapy.all import sniff, IP, TCP, UDP, Raw

import config
from config import (
    JWT_SECRET_KEY, JWT_ACCESS_TOKEN_EXPIRES_HOURS,
    ADMIN_USERNAME, ADMIN_PASSWORD,
    ALLOWED_ORIGINS,
    AUTO_BLOCK_CRITICAL,
    AUTO_BLOCK_HIGH_THRESHOLD, AUTO_BLOCK_HIGH_WINDOW_SECONDS,
    UPLOAD_FOLDER
)
from database import (
    init_db, save_alert, get_alerts, get_alert_stats, export_alerts_csv,
    block_ip_db, unblock_ip_db, is_ip_blocked, get_blocked_ips,
    save_event, get_events,
    add_whitelist_db, remove_whitelist_db, get_whitelist_db, is_whitelisted_db,
    add_custom_rule_db, get_custom_rules_db, toggle_custom_rule_db, delete_custom_rule_db,
    create_user_db, verify_user_credentials_db, get_users_db, update_user_db, delete_user_db
)
from signature_engine import SignatureEngine
from anomaly_engine import AnomalyEngine
from notifier import dispatch as notify


# ── Role-Based Access Control (RBAC) Decorator ──────────────────────────────
def role_required(*allowed_roles):
    def decorator(fn):
        @wraps(fn)
        @jwt_required()
        def wrapper(*args, **kwargs):
            claims = get_jwt()
            user_role = claims.get("role", "Viewer")
            if user_role not in allowed_roles and "Admin" not in allowed_roles and user_role != "Admin":
                return jsonify({"error": f"Role '{user_role}' unauthorized for this action. Required: {', '.join(allowed_roles)}"}), 403
            return fn(*args, **kwargs)
        return wrapper
    return decorator



# ─────────────────────────────────────────────────────────────────────────────
#  App Initialization
# ─────────────────────────────────────────────────────────────────────────────

app = Flask(__name__)
app.config["SECRET_KEY"]                  = JWT_SECRET_KEY
app.config["JWT_SECRET_KEY"]              = JWT_SECRET_KEY
app.config["JWT_ACCESS_TOKEN_EXPIRES"]    = timedelta(hours=JWT_ACCESS_TOKEN_EXPIRES_HOURS)
app.config["JWT_TOKEN_LOCATION"]          = ["headers", "query_string"]
app.config["JWT_QUERY_STRING_NAME"]       = "token"

jwt     = JWTManager(app)

# Apply CORS to all REST API routes & SocketIO
CORS(app, resources={
    r"/api/*": {"origins": "*"},
}, supports_credentials=True)

socketio = SocketIO(
    app,
    cors_allowed_origins="*",
    async_mode="threading"
)


# ─────────────────────────────────────────────────────────────────────────────
#  Engines & State
# ─────────────────────────────────────────────────────────────────────────────

packet_queue = queue.Queue(maxsize=5000)  # Bounded queue — prevents OOM
sig_engine   = SignatureEngine()
anom_engine  = AnomalyEngine()

# Auto-block tracking: ip -> [threat_timestamps] for HIGH severity rate limiting
_high_hits: dict = collections.defaultdict(list)
_blocked_set: set = set()   # In-memory set for fast O(1) checks
_blocked_lock = threading.Lock()

# ─────────────────────────────────────────────────────────────────────────────
#  Firewall Control
# ─────────────────────────────────────────────────────────────────────────────

_PROTECTED_IPS = {"127.0.0.1", "0.0.0.0", "::1"}

def _execute_block(ip: str) -> bool:
    """Execute OS-level firewall block. Returns True on success."""
    if ip in _PROTECTED_IPS or ip.startswith("10."):
        return False
    os_name = platform.system()
    if os_name == "Linux":
        cmd = f"iptables -A INPUT -s {ip} -j DROP"
    elif os_name == "Windows":
        cmd = (f'netsh advfirewall firewall add rule name="NIDS_Block_{ip}" '
               f'dir=in action=block remoteip={ip}')
    elif os_name == "Darwin":
        cmd = f'echo "block drop in from {ip} to any" | pfctl -a "com.apple/nids" -f -'
    else:
        return False

    result = os.system(cmd)
    return result == 0


def _execute_unblock(ip: str) -> bool:
    """Remove OS-level firewall block. Returns True on success."""
    os_name = platform.system()
    if os_name == "Linux":
        cmd = f"iptables -D INPUT -s {ip} -j DROP"
    elif os_name == "Windows":
        cmd = f'netsh advfirewall firewall delete rule name="NIDS_Block_{ip}"'
    elif os_name == "Darwin":
        cmd = f'pfctl -a "com.apple/nids" -F rules'
    else:
        return False
    return os.system(cmd) == 0


def block_ip(ip: str, reason: str, severity: str, by: str = "system"):
    """Full block: OS firewall + DB record + in-memory set + WebSocket notification."""
    with _blocked_lock:
        if ip in _blocked_set:
            return
        _blocked_set.add(ip)

    _execute_block(ip)
    block_ip_db(ip, reason, severity, by)
    save_event(f"[FIREWALL] Blocked {ip} — {reason} ({severity})", "CRITICAL")

    socketio.emit("ip_blocked", {
        "ip":        ip,
        "reason":    reason,
        "severity":  severity,
        "blocked_by": by,
        "timestamp": time.strftime("%H:%M:%S")
    })
    socketio.emit("system_log", {
        "message":   f"[AUTO-BLOCK] {ip} blocked — {reason}",
        "timestamp": time.strftime("%H:%M:%S")
    })

# ─────────────────────────────────────────────────────────────────────────────
#  Auto-Response Policy Engine
# ─────────────────────────────────────────────────────────────────────────────

def _apply_auto_response(alert: dict):
    ip       = alert.get("src_ip", "")
    severity = alert.get("severity", "")

    if not ip or ip in _PROTECTED_IPS:
        return

    # Policy: CRITICAL → immediate auto-block
    if severity == "CRITICAL" and AUTO_BLOCK_CRITICAL:
        block_ip(ip, alert["description"], severity, by="system-auto")
        return

    # Policy: HIGH → block after N hits within window
    if severity == "HIGH":
        now = time.time()
        _high_hits[ip].append(now)
        _high_hits[ip] = [
            t for t in _high_hits[ip]
            if now - t < AUTO_BLOCK_HIGH_WINDOW_SECONDS
        ]
        if len(_high_hits[ip]) >= AUTO_BLOCK_HIGH_THRESHOLD:
            block_ip(
                ip,
                f"Rate-based auto-block: {len(_high_hits[ip])} HIGH threats in "
                f"{AUTO_BLOCK_HIGH_WINDOW_SECONDS}s",
                severity,
                by="system-rate"
            )

# ─────────────────────────────────────────────────────────────────────────────
#  Packet Processing
# ─────────────────────────────────────────────────────────────────────────────

def process_packet(packet):
    if IP not in packet:
        return
    try:
        src_ip = packet[IP].src
        # Fast-skip already-blocked IPs at ingress
        if src_ip in _blocked_set:
            return

        info = {
            "src_ip":   src_ip,
            "dst_ip":   packet[IP].dst,
            "size":     len(packet),
            "protocol": packet[IP].proto,
            "src_port": None,
            "dst_port": None,
            "payload":  b"",
            "tcp_flags": None,
        }
        if TCP in packet:
            info["src_port"]  = packet[TCP].sport
            info["dst_port"]  = packet[TCP].dport
            info["tcp_flags"] = packet[TCP].flags
            if hasattr(packet[TCP], "load"):
                info["payload"] = packet[TCP].load
        elif UDP in packet:
            info["src_port"] = packet[UDP].sport
            info["dst_port"] = packet[UDP].dport
        if Raw in packet:
            info["payload"] = info["payload"] or packet[Raw].load

        # Non-blocking put — drop packet if queue is full
        try:
            packet_queue.put_nowait(info)
        except queue.Full:
            pass  # Graceful degradation under extreme load
    except Exception:
        pass


# ─────────────────────────────────────────────────────────────────────────────
#  Analysis Worker Thread
# ─────────────────────────────────────────────────────────────────────────────

def analysis_thread_worker():
    print("[*] Enterprise Analysis Thread started.")
    save_event("Analysis worker started", "INFO")

    last_stat_emit = time.time()
    tcp_count = udp_count = other_count = 0
    clean_count = threat_count = 0
    batch_size = batch_count = 0

    while True:
        info = None
        try:
            info = packet_queue.get(timeout=0.5)
        except queue.Empty:
            pass

        if info:
            try:
                src_ip   = info.get("src_ip", "unknown")
                dst_ip   = info.get("dst_ip", "unknown")
                src_port = info.get("src_port") or "any"
                dst_port = info.get("dst_port") or "any"
                proto    = info.get("protocol", 0)

                if proto == 6:   tcp_count   += 1
                elif proto == 17: udp_count  += 1
                else:             other_count += 1

                # ── IP Whitelist Bypass Check ─────────────────────────────────
                if is_whitelisted_db(src_ip) or is_whitelisted_db(dst_ip):
                    clean_count += 1
                    batch_size  += info["size"]
                    batch_count += 1
                    proto_str = "TCP" if proto == 6 else "UDP" if proto == 17 else "RAW"
                    socketio.emit("live_packet", {
                        "timestamp": time.strftime("%H:%M:%S"),
                        "src":       src_ip,
                        "dst":       dst_ip,
                        "proto":     proto_str,
                        "size":      info["size"],
                        "src_port":  src_port,
                        "dst_port":  dst_port,
                        "whitelisted": True
                    })
                    continue

                alert = None


                # ── Signature Check ────────────────────────────────────────────
                is_sig, sig_desc, sig_cat, sig_sev = sig_engine.analyze(info)
                if is_sig:
                    alert = {
                        "type":        "Signature",
                        "category":    sig_cat,
                        "description": sig_desc,
                        "severity":    sig_sev,
                        "src_ip":      src_ip,
                        "dst_ip":      dst_ip,
                        "src_port":    str(src_port),
                        "dst_port":    str(dst_port),
                        "source":      f"{src_ip}:{src_port}",
                        "destination": f"{dst_ip}:{dst_port}",
                        "timestamp":   time.strftime("%H:%M:%S"),
                    }

                # ── Anomaly Check ──────────────────────────────────────────────
                is_anom, anom_desc, anom_cat, anom_sev = anom_engine.analyze(info)
                if is_anom:
                    if alert is None or _severity_rank(anom_sev) > _severity_rank(alert["severity"]):
                        alert = {
                            "type":        "Anomaly",
                            "category":    anom_cat,
                            "description": anom_desc,
                            "severity":    anom_sev,
                            "src_ip":      src_ip,
                            "dst_ip":      dst_ip,
                            "src_port":    str(src_port),
                            "dst_port":    str(dst_port),
                            "source":      f"{src_ip}:{src_port}",
                            "destination": f"{dst_ip}:{dst_port}",
                            "timestamp":   time.strftime("%H:%M:%S"),
                        }

                if alert:
                    threat_count += 1
                    alert["id"] = save_alert(alert)
                    _apply_auto_response(alert)
                    notify(alert)
                    socketio.emit("new_alert", alert)
                    socketio.emit("system_log", {
                        "message":   f"[{alert['severity']}][{alert['type']}] "
                                     f"{alert['category']}: {alert['description'][:80]}",
                        "timestamp": time.strftime("%H:%M:%S")
                    })
                else:
                    clean_count += 1

                batch_size  += info["size"]
                batch_count += 1

                # Emit raw packet sample
                proto_str = "TCP" if proto == 6 else "UDP" if proto == 17 else "RAW"
                socketio.emit("live_packet", {
                    "timestamp": time.strftime("%H:%M:%S"),
                    "src":       src_ip,
                    "dst":       dst_ip,
                    "proto":     proto_str,
                    "size":      info["size"],
                    "src_port":  src_port,
                    "dst_port":  dst_port,
                })
            except Exception as e:
                print(f"[!] Analysis error: {e}")
            finally:
                packet_queue.task_done()

        # ── Periodic 1-second heartbeat stats ──────────────────────────────────
        now = time.time()
        if now - last_stat_emit >= 1.0:
            socketio.emit("traffic_stat", {
                "size":      batch_size,
                "count":     batch_count,
                "timestamp": time.strftime("%H:%M:%S"),
                "protocols": {"TCP": tcp_count, "UDP": udp_count, "Other": other_count},
                "ratios":    {"Clean": clean_count, "Threats": threat_count},
            })
            batch_size = batch_count = 0
            last_stat_emit = now


def _severity_rank(s: str) -> int:
    return {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}.get(s, 0)

# ─────────────────────────────────────────────────────────────────────────────
#  Synthetic Traffic Simulator (Fallback / Demo / Idle Mode)
# ─────────────────────────────────────────────────────────────────────────────

def _start_traffic_simulator():
    """Generates realistic ambient network traffic when physical sniffer is idle or missing."""
    import random
    print("[*] Starting Synthetic Traffic Generator (Fallback / Demo Mode)...")
    save_event("Synthetic traffic simulator active", "INFO")

    clean_ips = [
        "192.168.1.15", "192.168.1.42", "192.168.1.108",
        "10.0.0.12", "172.16.0.4", "8.8.8.8", "1.1.1.1"
    ]
    attacker_ips = [
        "185.153.196.22", "45.142.212.100", "194.165.16.70",
        "192.168.1.100", "10.0.0.50"
    ]
    attack_payloads = [
        (b"GET /index.php?id=1+union+select+1,2,3 HTTP/1.1", "SQL Injection"),
        (b"GET /../../etc/passwd HTTP/1.1", "Path Traversal"),
        (b"POST /api/comment <script>alert(1)</script> HTTP/1.1", "XSS"),
        (b"POST /cmd.exe?c=dir HTTP/1.1", "RCE"),
    ]

    while True:
        # If queue already has pending items from physical sniffer, pause simulator
        if packet_queue.qsize() < 10:
            # 85% clean traffic, 15% threat simulation
            is_attack = random.random() < 0.15
            if is_attack:
                src_ip = random.choice(attacker_ips)
                payload, _ = random.choice(attack_payloads)
                dst_port = random.choice([80, 443, 4444, 3389, 22])
            else:
                src_ip = random.choice(clean_ips)
                payload = b"GET /api/v1/resource HTTP/1.1\r\nHost: example.com\r\n\r\n"
                dst_port = random.choice([80, 443, 53, 8080])

            pkt_info = {
                "src_ip":   src_ip,
                "dst_ip":   "192.168.1.1",
                "size":     random.randint(64, 4500),
                "protocol": 6 if random.random() > 0.3 else 17,
                "src_port": random.randint(1024, 65535),
                "dst_port": dst_port,
                "payload":  payload,
                "tcp_flags": 0x02 if is_attack else 0x18
            }
            try:
                packet_queue.put_nowait(pkt_info)
            except queue.Full:
                pass

        time.sleep(random.uniform(0.15, 0.6))


def _is_admin():
    try:
        return os.getuid() == 0
    except AttributeError:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0


def start_sniffer():
    time.sleep(2)
    if not _is_admin():
        msg = "CRITICAL: Admin privileges missing. Starting Traffic Simulator Mode for live demo..."
        print(f"[!] {msg}")
        save_event(msg, "WARN")
        socketio.emit("system_log", {"message": msg, "timestamp": time.strftime("%H:%M:%S")})
        # Start simulator fallback
        threading.Thread(target=_start_traffic_simulator, daemon=True).start()
        return

    save_event("Network sniffer initialized", "INFO")
    socketio.emit("system_log", {
        "message":   "Network Sniffer Active — Enterprise Mode.",
        "timestamp": time.strftime("%H:%M:%S")
    })

    # Auto-detect active working interface for Scapy on Windows
    try:
        from scapy.all import conf, get_working_ifaces
        best_iface = None
        for iface in get_working_ifaces():
            ip_str = getattr(iface, "ip", "") or ""
            name_str = (getattr(iface, "name", "") or "").lower()
            if ip_str and not ip_str.startswith("127.") and not ip_str.startswith("169.254."):
                if "bluetooth" not in name_str and "virtual" not in name_str and "vethernet" not in name_str:
                    best_iface = iface
                    break
                elif best_iface is None:
                    best_iface = iface
        if best_iface:
            conf.iface = best_iface
            print(f"[*] Bound Scapy sniffer to active interface: {best_iface.name} ({best_iface.ip})")
    except Exception as e:
        print(f"[*] Scapy interface bound to default: {e}")


    try:
        sniff(prn=process_packet, store=False)
    except Exception as e:
        msg = f"Physical sniffing error ({e}). Starting Traffic Simulator Fallback..."
        print(f"[!] {msg}")
        save_event(msg, "ERROR")
        socketio.emit("system_log", {"message": msg, "timestamp": time.strftime("%H:%M:%S")})
        threading.Thread(target=_start_traffic_simulator, daemon=True).start()

# ─────────────────────────────────────────────────────────────────────────────
#  REST API
# ─────────────────────────────────────────────────────────────────────────────

# ── Health Check (unauthenticated) ────────────────────────────────────────────
@app.route("/api/health")
def health():
    return jsonify({"status": "ok", "engine": "NIDS-Nexus Enterprise", "version": "2.0"})


# ── Authentication & User Info ────────────────────────────────────────────────
@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    password = data.get("password", "").strip()

    # 1. Verify against SQLite users table
    user = verify_user_credentials_db(username, password)
    if user:
        token = create_access_token(identity=username, additional_claims={"role": user["role"]})
        return jsonify({"access_token": token, "username": username, "role": user["role"]})

    # 2. Fallback to env default admin if database user not found
    if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
        token = create_access_token(identity=username, additional_claims={"role": "Admin"})
        return jsonify({"access_token": token, "username": username, "role": "Admin"})

    return jsonify({"error": "Invalid username or password"}), 401


@app.route("/api/me")
@jwt_required()
def api_me():
    claims = get_jwt()
    username = get_jwt_identity()
    return jsonify({
        "username": username,
        "role": claims.get("role", "Viewer")
    })


# ── User & Role Management (Admin Only) ──────────────────────────────────────
@app.route("/api/users", methods=["GET"])
@role_required("Admin")
def api_users_list():
    return jsonify(get_users_db())


@app.route("/api/users", methods=["POST"])
@role_required("Admin")
def api_users_create():
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    password = data.get("password", "").strip()
    role     = data.get("role", "Viewer")
    email    = data.get("email", "").strip()

    if not username or not password:
        return jsonify({"error": "username and password are required"}), 400

    ok = create_user_db(username, password, role, email)
    if ok:
        analyst = get_jwt_identity()
        save_event(f"User '{username}' ({role}) created by {analyst}", "INFO")
        return jsonify({"success": True, "username": username, "role": role})
    return jsonify({"error": "Username already exists"}), 400


@app.route("/api/users/<int:user_id>", methods=["PUT"])
@role_required("Admin")
def api_users_update(user_id):
    data = request.get_json(silent=True) or {}
    role     = data.get("role")
    password = data.get("password")
    email    = data.get("email")
    ok = update_user_db(user_id, role, password, email)
    if ok:
        analyst = get_jwt_identity()
        save_event(f"User ID {user_id} updated by {analyst}", "INFO")
    return jsonify({"success": ok, "user_id": user_id})


@app.route("/api/users/<int:user_id>", methods=["DELETE"])
@role_required("Admin")
def api_users_delete(user_id):
    analyst = get_jwt_identity()
    ok = delete_user_db(user_id)
    if ok:
        save_event(f"User ID {user_id} deleted by {analyst}", "WARN")
    return jsonify({"success": ok, "user_id": user_id})



# ── Alerts ────────────────────────────────────────────────────────────────────
@app.route("/api/alerts")
@jwt_required()
def api_alerts():
    page      = int(request.args.get("page", 1))
    per_page  = min(int(request.args.get("per_page", 50)), 500)
    a_type    = request.args.get("type")
    severity  = request.args.get("severity")
    src_ip    = request.args.get("src_ip")
    since     = request.args.get("since_epoch", type=float)
    total, rows = get_alerts(page, per_page, a_type, severity, src_ip, since)
    return jsonify({
        "total": total, "page": page, "per_page": per_page, "data": rows
    })


@app.route("/api/alerts/export")
@jwt_required()
def api_export():
    fmt      = request.args.get("format", "csv")
    a_type   = request.args.get("type")
    severity = request.args.get("severity")
    if fmt == "json":
        _, rows = get_alerts(page=1, per_page=10000, alert_type=a_type, severity=severity)
        return jsonify(rows)
    csv_data = export_alerts_csv(a_type, severity)
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=nids_alerts.csv"}
    )


@app.route("/api/stats")
@jwt_required()
def api_stats():
    return jsonify(get_alert_stats())


# ── Blocked IPs ───────────────────────────────────────────────────────────────
@app.route("/api/blocked-ips", methods=["GET"])
@jwt_required()
def api_blocked_list():
    return jsonify(get_blocked_ips())


@app.route("/api/block-ip", methods=["POST"])
@role_required("Admin", "Analyst")
def api_block():
    data = request.get_json(silent=True) or {}
    ip   = data.get("ip", "").strip()
    reason = data.get("reason", "Manual block via API")
    severity = data.get("severity", "HIGH")
    if not ip:
        return jsonify({"error": "ip is required"}), 400
    analyst = get_jwt_identity()
    block_ip(ip, reason, severity, by=f"analyst:{analyst}")
    return jsonify({"blocked": ip, "by": analyst})


@app.route("/api/block-ip/<ip>", methods=["DELETE"])
@role_required("Admin", "Analyst")
def api_unblock(ip):
    analyst = get_jwt_identity()
    ok = unblock_ip_db(ip)
    if ok:
        _execute_unblock(ip)
        with _blocked_lock:
            _blocked_set.discard(ip)
        save_event(f"IP {ip} unblocked by {analyst}", "INFO")
        socketio.emit("ip_unblocked", {"ip": ip, "timestamp": time.strftime("%H:%M:%S")})
    return jsonify({"unblocked": ip, "success": ok})



# ── Rules ─────────────────────────────────────────────────────────────────────
@app.route("/api/rules")
@jwt_required()
def api_rules():
    rules_payload = {
        "port_rules":    [
            {"port": p, **info}
            for p, info in sig_engine.suspicious_ports.items()
        ],
        "payload_rules": [
            {
                "name":        r["name"],
                "category":    r["category"],
                "severity":    r["severity"],
                "cve":         r["cve"],
                "description": r["description"],
            }
            for r in sig_engine.payload_patterns
        ],
        "blacklisted_ips": list(sig_engine.blacklisted_ips),
        "anomaly_detectors": [
            {"name": "DoS/DDoS Flood",         "threshold": ">200 pkt/10s",      "severity": "CRITICAL"},
            {"name": "Port Scan",               "threshold": ">15 ports/30s",     "severity": "HIGH"},
            {"name": "Brute Force",             "threshold": ">10 attempts/60s",  "severity": "HIGH"},
            {"name": "C2 Beaconing",            "threshold": "IAT variance <25ms²", "severity": "HIGH"},
            {"name": "Data Exfiltration",       "threshold": ">10MB/60s",         "severity": "CRITICAL"},
            {"name": "Slow Loris / SYN Flood",  "threshold": ">25 SYN/30s",       "severity": "HIGH"},
            {"name": "Payload Entropy Anomaly", "threshold": "Entropy >7.5",      "severity": "MEDIUM"},
            {"name": "Protocol Abuse",          "threshold": "UDP on TCP ports",  "severity": "MEDIUM"},
            {"name": "Large Packet Bombing",    "threshold": ">8000B packet",     "severity": "HIGH"},
            {"name": "ML Neural Anomaly",       "threshold": "IsolationForest <-0.5", "severity": "HIGH"},
        ]
    }
    return jsonify(rules_payload)


# ── System Events ─────────────────────────────────────────────────────────────
@app.route("/api/events")
@jwt_required()
def api_events():
    limit = min(int(request.args.get("limit", 200)), 1000)
    return jsonify(get_events(limit))


# ── IP Whitelist Management ───────────────────────────────────────────────────
@app.route("/api/whitelist", methods=["GET"])
@jwt_required()
def api_whitelist_list():
    return jsonify(get_whitelist_db())


@app.route("/api/whitelist", methods=["POST"])
@role_required("Admin", "Analyst")
def api_whitelist_add():
    data = request.get_json(silent=True) or {}
    ip   = data.get("ip_or_cidr", "").strip()
    reason = data.get("reason", "Added via Web UI")
    if not ip:
        return jsonify({"error": "ip_or_cidr is required"}), 400
    analyst = get_jwt_identity()
    ok = add_whitelist_db(ip, reason, added_by=analyst)
    if ok:
        save_event(f"IP {ip} whitelisted by {analyst}", "INFO")
        socketio.emit("system_log", {"message": f"[WHITELIST] Added {ip} — {reason}", "timestamp": time.strftime("%H:%M:%S")})
    return jsonify({"success": ok, "ip": ip})


@app.route("/api/whitelist/<item_id>", methods=["DELETE"])
@role_required("Admin", "Analyst")
def api_whitelist_remove(item_id):
    analyst = get_jwt_identity()
    ok = remove_whitelist_db(item_id)
    if ok:
        save_event(f"Whitelist item {item_id} removed by {analyst}", "INFO")
    return jsonify({"success": ok, "id": item_id})


# ── Dynamic Custom Signature Rules ───────────────────────────────────────────
@app.route("/api/custom-rules", methods=["GET"])
@jwt_required()
def api_custom_rules_list():
    return jsonify(get_custom_rules_db())


@app.route("/api/custom-rules", methods=["POST"])
@role_required("Admin")
def api_custom_rules_add():
    data = request.get_json(silent=True) or {}
    rule_type = data.get("rule_type", "payload").lower()
    name = data.get("name", "").strip()
    val = data.get("pattern_or_port", "").strip()
    category = data.get("category", "Custom")
    severity = data.get("severity", "HIGH")
    description = data.get("description", "")
    if not name or not val:
        return jsonify({"error": "name and pattern_or_port are required"}), 400

    rule_id = add_custom_rule_db(rule_type, name, val, category, severity, description)
    sig_engine.reload_rules()
    analyst = get_jwt_identity()
    save_event(f"Custom rule '{name}' added by {analyst}", "INFO")
    return jsonify({"success": True, "id": rule_id})


@app.route("/api/custom-rules/<int:rule_id>/toggle", methods=["PUT"])
@role_required("Admin")
def api_custom_rules_toggle(rule_id):
    data = request.get_json(silent=True) or {}
    enabled = data.get("enabled", True)
    ok = toggle_custom_rule_db(rule_id, enabled)
    sig_engine.reload_rules()
    return jsonify({"success": ok, "id": rule_id, "enabled": enabled})


@app.route("/api/custom-rules/<int:rule_id>", methods=["DELETE"])
@role_required("Admin")
def api_custom_rules_delete(rule_id):
    ok = delete_custom_rule_db(rule_id)
    sig_engine.reload_rules()
    return jsonify({"success": ok, "id": rule_id})



# ── PCAP File Forensic Analysis ───────────────────────────────────────────────
@app.route("/api/pcap/upload", methods=["POST"])
@jwt_required()
def api_pcap_upload():
    if "file" not in request.files:
        return jsonify({"error": "No file field in request"}), 400
    file = request.files["file"]
    if file.filename == "":
        return jsonify({"error": "Empty filename"}), 400

    save_path = UPLOAD_FOLDER / file.filename
    file.save(save_path)

    try:
        from scapy.all import rdpcap, IP, TCP, UDP, Raw
        packets = rdpcap(str(save_path))
    except Exception as e:
        return jsonify({"error": f"Scapy failed to parse PCAP file: {e}"}), 400

    total_packets = len(packets)
    threats_found = []
    proto_counts = {"TCP": 0, "UDP": 0, "Other": 0}
    ip_counts = collections.defaultdict(int)

    for idx, pkt in enumerate(packets):
        if IP not in pkt:
            continue
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst
        ip_counts[src_ip] += 1
        proto = pkt[IP].proto
        if proto == 6:   proto_counts["TCP"] += 1
        elif proto == 17: proto_counts["UDP"] += 1
        else:             proto_counts["Other"] += 1

        info = {
            "src_ip":   src_ip,
            "dst_ip":   dst_ip,
            "size":     len(pkt),
            "protocol": proto,
            "src_port": None,
            "dst_port": None,
            "payload":  b"",
            "tcp_flags": None,
        }
        if TCP in pkt:
            info["src_port"]  = pkt[TCP].sport
            info["dst_port"]  = pkt[TCP].dport
            info["tcp_flags"] = pkt[TCP].flags
            if hasattr(pkt[TCP], "load"):
                info["payload"] = pkt[TCP].load
        elif UDP in pkt:
            info["src_port"] = pkt[UDP].sport
            info["dst_port"] = pkt[UDP].dport
        if Raw in pkt:
            info["payload"] = info["payload"] or pkt[Raw].load

        # Skip whitelisted IPs
        if is_whitelisted_db(src_ip) or is_whitelisted_db(dst_ip):
            continue

        # Signature check
        is_sig, desc, cat, sev = sig_engine.analyze(info)
        if is_sig:
            threats_found.append({
                "packet_no":   idx + 1,
                "type":        "Signature",
                "category":    cat,
                "description": desc,
                "severity":    sev,
                "src_ip":      src_ip,
                "dst_ip":      dst_ip,
                "timestamp":   time.strftime("%H:%M:%S")
            })
        else:
            is_anom, desc, cat, sev = anom_engine.analyze(info)
            if is_anom:
                threats_found.append({
                    "packet_no":   idx + 1,
                    "type":        "Anomaly",
                    "category":    cat,
                    "description": desc,
                    "severity":    sev,
                    "src_ip":      src_ip,
                    "dst_ip":      dst_ip,
                    "timestamp":   time.strftime("%H:%M:%S")
                })

    top_sources = sorted(
        [{"ip": k, "count": v} for k, v in ip_counts.items()],
        key=lambda x: x["count"], reverse=True
    )[:5]

    return jsonify({
        "filename":      file.filename,
        "total_packets": total_packets,
        "threat_count":  len(threats_found),
        "protocols":     proto_counts,
        "top_sources":   top_sources,
        "threats":       threats_found[:200]
    })


# ── AI Model Configuration & Sensitivity Tuning ─────────────────────────────
@app.route("/api/ml/config", methods=["GET"])
@jwt_required()
def api_ml_config_get():
    return jsonify({
        "model_type":    getattr(anom_engine, "model_type", "isolation_forest"),
        "contamination": getattr(anom_engine, "contamination", 0.01),
        "is_trained":    getattr(anom_engine, "is_trained", False),
    })


@app.route("/api/ml/config", methods=["POST"])
@role_required("Admin")
def api_ml_config_post():
    data = request.get_json(silent=True) or {}
    mtype  = data.get("model_type")
    contam = data.get("contamination")
    ok = anom_engine.update_tuning(mtype, contam)
    analyst = get_jwt_identity()
    save_event(f"ML Tuning updated (model={anom_engine.model_type}, contam={anom_engine.contamination}) by {analyst}", "INFO")
    return jsonify({
        "success":       ok,
        "model_type":    anom_engine.model_type,
        "contamination": anom_engine.contamination,
        "is_trained":    anom_engine.is_trained
    })


# ── Threat Intelligence Sync (STIX 2.1 / JSON) ────────────────────────────────
@app.route("/api/threat-intel/export", methods=["GET"])
@jwt_required()
def api_threat_intel_export():
    blocked = get_blocked_ips()
    custom  = get_custom_rules_db()

    stix_objects = []
    for b in blocked:
        if not b.get("unblocked_at"):
            stix_objects.append({
                "type":         "indicator",
                "spec_version": "2.1",
                "id":           f"indicator--blocked-{b['id']}",
                "pattern":      f"[ipv4-addr:value = '{b['ip']}']",
                "pattern_type": "stix",
                "valid_from":   b["blocked_at"],
                "description":  b.get("reason", "NIDS Blocked IP Threat")
            })

    return jsonify({
        "type":      "bundle",
        "id":        f"bundle--nids-{int(time.time())}",
        "objects":   stix_objects,
        "node_name": platform.node()
    })


@app.route("/api/threat-intel/import", methods=["POST"])
@role_required("Admin", "Analyst")
def api_threat_intel_import():
    data = request.get_json(silent=True) or {}
    ips  = data.get("ips", [])
    analyst = get_jwt_identity()
    imported_count = 0
    for item in ips:
        ip = item if isinstance(item, str) else item.get("ip")
        reason = "Imported Threat Feed" if isinstance(item, str) else item.get("reason", "Imported Threat Feed")
        if ip:
            block_ip(ip, reason, "HIGH", by=f"import:{analyst}")
            imported_count += 1
    return jsonify({"success": True, "imported_count": imported_count})




# ── Frontend Static Assets Route for Standalone Execution ───────────────────
def get_resource_path(relative_path):
    if hasattr(sys, "_MEIPASS"):
        return os.path.join(sys._MEIPASS, relative_path)
    return os.path.abspath(os.path.join(os.path.dirname(__file__), relative_path))

DIST_DIR = get_resource_path(os.path.join("frontend", "dist"))

@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def serve_frontend(path):
    if path.startswith("api/") or path.startswith("socket.io"):
        return jsonify({"error": "Not Found"}), 404
    if path and os.path.exists(os.path.join(DIST_DIR, path)):
        return send_from_directory(DIST_DIR, path)
    if os.path.exists(os.path.join(DIST_DIR, "index.html")):
        return send_from_directory(DIST_DIR, "index.html")
    return jsonify({"message": "NIDS-Nexus Enterprise API. Use /api/login to authenticate."})



# ─────────────────────────────────────────────────────────────────────────────
#  WebSocket Events
# ─────────────────────────────────────────────────────────────────────────────

@socketio.on("connect")
def on_connect():
    # Validate JWT token passed as query param: ?token=<jwt>
    try:
        verify_jwt_in_request(locations=["query_string"])
        print(f"[WS] Authenticated client connected.")
        socketio.emit("system_log", {
            "message":   "Dashboard connected — Enterprise Mode active.",
            "timestamp": time.strftime("%H:%M:%S")
        })
    except Exception:
        print("[WS] Unauthenticated connection rejected.")
        return False   # Reject the connection


@socketio.on("block_ip")
@jwt_required()
def handle_block_ip(data):
    ip     = data.get("ip", "").strip()
    reason = data.get("reason", "Manual block from dashboard")
    if ip:
        analyst = get_jwt_identity()
        block_ip(ip, reason, "HIGH", by=f"analyst:{analyst}")


@socketio.on("unblock_ip")
@jwt_required()
def handle_unblock_ip(data):
    ip = data.get("ip", "").strip()
    if ip:
        analyst = get_jwt_identity()
        unblock_ip_db(ip)
        _execute_unblock(ip)
        with _blocked_lock:
            _blocked_set.discard(ip)
        save_event(f"IP {ip} unblocked via dashboard by {analyst}", "INFO")
        socketio.emit("ip_unblocked", {"ip": ip, "timestamp": time.strftime("%H:%M:%S")})


# ─────────────────────────────────────────────────────────────────────────────
#  Startup
# ─────────────────────────────────────────────────────────────────────────────

def _auto_open_browser():
    time.sleep(1.8)
    try:
        import webbrowser
        webbrowser.open("http://localhost:5000/")
    except Exception:
        pass


if __name__ == "__main__":
    # Initialize database
    init_db()

    # Load existing blocked IPs into in-memory set
    for blocked in get_blocked_ips():
        if not blocked.get("unblocked_at"):
            _blocked_set.add(blocked["ip"])
    print(f"[*] Loaded {len(_blocked_set)} previously blocked IPs.")

    # Start workers
    threading.Thread(target=analysis_thread_worker, daemon=True).start()
    threading.Thread(target=start_sniffer,           daemon=True).start()
    threading.Thread(target=_auto_open_browser,       daemon=True).start()

    save_event("NIDS-Nexus Enterprise started", "INFO")
    print("[*] NIDS-Nexus Enterprise starting on http://0.0.0.0:5000")
    print("[*] Dashboard available at: http://localhost:5000/")
    socketio.run(
        app, debug=False, host="0.0.0.0", port=5000,
        allow_unsafe_werkzeug=True
    )

