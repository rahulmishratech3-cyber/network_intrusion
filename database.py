"""
NIDS-Nexus Enterprise — SQLite Persistence Layer
Manages alerts, blocked IPs, and system event logs.
All data survives backend restarts.
"""

import sqlite3
import time
from contextlib import contextmanager
from config import DB_PATH


@contextmanager
def get_db():
    """Thread-safe SQLite connection context manager."""
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")  # Write-Ahead Log for concurrency
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    """Create all tables if they don't exist."""
    with get_db() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS alerts (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                type        TEXT NOT NULL,           -- 'Signature' or 'Anomaly'
                category    TEXT,                    -- e.g. 'SQL Injection', 'DoS Flood'
                description TEXT NOT NULL,
                src_ip      TEXT,
                dst_ip      TEXT,
                src_port    TEXT,
                dst_port    TEXT,
                severity    TEXT DEFAULT 'MEDIUM',   -- LOW/MEDIUM/HIGH/CRITICAL
                status      TEXT DEFAULT 'open',     -- open/blocked/acknowledged
                timestamp   TEXT NOT NULL,
                epoch       REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS blocked_ips (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                ip           TEXT NOT NULL UNIQUE,
                reason       TEXT,
                severity     TEXT,
                blocked_at   TEXT NOT NULL,
                blocked_by   TEXT DEFAULT 'system',  -- 'system' or 'analyst'
                unblocked_at TEXT
            );

            CREATE TABLE IF NOT EXISTS system_events (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                message   TEXT NOT NULL,
                level     TEXT DEFAULT 'INFO',       -- INFO/WARN/ERROR/CRITICAL
                timestamp TEXT NOT NULL,
                epoch     REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS whitelist_ips (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_or_cidr TEXT NOT NULL UNIQUE,
                reason     TEXT,
                added_by   TEXT DEFAULT 'analyst',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS custom_rules (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_type       TEXT NOT NULL,           -- 'payload' or 'port' or 'ip'
                name            TEXT NOT NULL,
                pattern_or_port TEXT NOT NULL,
                category        TEXT DEFAULT 'Custom',
                severity        TEXT DEFAULT 'HIGH',
                description     TEXT,
                enabled         INTEGER DEFAULT 1,
                created_at      TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                username      TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role          TEXT NOT NULL DEFAULT 'Viewer',  -- 'Admin', 'Analyst', 'Viewer'
                email         TEXT,
                created_at    TEXT NOT NULL,
                last_login    TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_alerts_epoch     ON alerts(epoch DESC);
            CREATE INDEX IF NOT EXISTS idx_alerts_src_ip    ON alerts(src_ip);
            CREATE INDEX IF NOT EXISTS idx_alerts_severity  ON alerts(severity);
            CREATE INDEX IF NOT EXISTS idx_blocked_ip       ON blocked_ips(ip);
            CREATE INDEX IF NOT EXISTS idx_events_epoch     ON system_events(epoch DESC);
            CREATE INDEX IF NOT EXISTS idx_whitelist_ip      ON whitelist_ips(ip_or_cidr);
            CREATE INDEX IF NOT EXISTS idx_users_username    ON users(username);
        """)
        # Seed default Admin user if table is empty
        _seed_default_admin(conn)
    print("[DB] Database initialized successfully.")


def _seed_default_admin(conn):
    try:
        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count == 0:
            from werkzeug.security import generate_password_hash
            from config import ADMIN_USERNAME, ADMIN_PASSWORD
            phash = generate_password_hash(ADMIN_PASSWORD)
            conn.execute("""
                INSERT INTO users (username, password_hash, role, email, created_at)
                VALUES (?, ?, ?, ?, ?)
            """, (ADMIN_USERNAME, phash, "Admin", "admin@nids-enterprise.com", time.strftime("%Y-%m-%d %H:%M:%S")))
            print(f"[DB] Default Admin user '{ADMIN_USERNAME}' created successfully.")
    except Exception as e:
        print(f"[DB] Failed to seed default admin: {e}")




# ── Alert Operations ──────────────────────────────────────────────────────────

def save_alert(alert: dict) -> int:
    with get_db() as conn:
        cur = conn.execute("""
            INSERT INTO alerts
              (type, category, description, src_ip, dst_ip, src_port, dst_port,
               severity, status, timestamp, epoch)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)
        """, (
            alert.get("type"),
            alert.get("category", ""),
            alert.get("description", ""),
            alert.get("src_ip"),
            alert.get("dst_ip"),
            str(alert.get("src_port", "")),
            str(alert.get("dst_port", "")),
            alert.get("severity", "MEDIUM"),
            "open",
            alert.get("timestamp", time.strftime("%Y-%m-%d %H:%M:%S")),
            time.time()
        ))
        return cur.lastrowid


def get_alerts(page=1, per_page=50, alert_type=None, severity=None,
               src_ip=None, since_epoch=None):
    where_clauses = []
    params = []
    if alert_type:
        where_clauses.append("type = ?"); params.append(alert_type)
    if severity:
        where_clauses.append("severity = ?"); params.append(severity.upper())
    if src_ip:
        where_clauses.append("src_ip = ?"); params.append(src_ip)
    if since_epoch:
        where_clauses.append("epoch >= ?"); params.append(since_epoch)

    where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
    offset = (page - 1) * per_page

    with get_db() as conn:
        total = conn.execute(
            f"SELECT COUNT(*) FROM alerts {where_sql}", params
        ).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM alerts {where_sql} ORDER BY epoch DESC LIMIT ? OFFSET ?",
            params + [per_page, offset]
        ).fetchall()
    return total, [dict(r) for r in rows]


def get_alert_stats():
    with get_db() as conn:
        total  = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        by_sev = conn.execute(
            "SELECT severity, COUNT(*) as cnt FROM alerts GROUP BY severity"
        ).fetchall()
        by_type = conn.execute(
            "SELECT type, COUNT(*) as cnt FROM alerts GROUP BY type"
        ).fetchall()
        recent_24h = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE epoch >= ?", (time.time() - 86400,)
        ).fetchone()[0]
    return {
        "total": total,
        "recent_24h": recent_24h,
        "by_severity": {r["severity"]: r["cnt"] for r in by_sev},
        "by_type": {r["type"]: r["cnt"] for r in by_type}
    }


def export_alerts_csv(alert_type=None, severity=None) -> str:
    _, rows = get_alerts(page=1, per_page=10000, alert_type=alert_type, severity=severity)
    if not rows:
        return "id,type,category,description,src_ip,dst_ip,severity,timestamp\n"
    headers = ["id", "type", "category", "description", "src_ip", "dst_ip",
               "src_port", "dst_port", "severity", "status", "timestamp"]
    lines = [",".join(headers)]
    for r in rows:
        lines.append(",".join(str(r.get(h, "")) for h in headers))
    return "\n".join(lines)


# ── Blocked IP Operations ─────────────────────────────────────────────────────

def block_ip_db(ip: str, reason: str, severity: str, blocked_by: str = "system") -> bool:
    """Returns True if newly blocked, False if already blocked."""
    try:
        with get_db() as conn:
            conn.execute("""
                INSERT INTO blocked_ips (ip, reason, severity, blocked_at, blocked_by)
                VALUES (?, ?, ?, ?, ?)
            """, (ip, reason, severity, time.strftime("%Y-%m-%d %H:%M:%S"), blocked_by))
        return True
    except sqlite3.IntegrityError:
        return False  # already blocked


def unblock_ip_db(ip: str) -> bool:
    with get_db() as conn:
        result = conn.execute(
            "UPDATE blocked_ips SET unblocked_at = ? WHERE ip = ? AND unblocked_at IS NULL",
            (time.strftime("%Y-%m-%d %H:%M:%S"), ip)
        )
        return result.rowcount > 0


def is_ip_blocked(ip: str) -> bool:
    with get_db() as conn:
        row = conn.execute(
            "SELECT id FROM blocked_ips WHERE ip = ? AND unblocked_at IS NULL", (ip,)
        ).fetchone()
    return row is not None


def get_blocked_ips():
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM blocked_ips ORDER BY blocked_at DESC"
        ).fetchall()
    return [dict(r) for r in rows]


# ── System Event Operations ───────────────────────────────────────────────────

def save_event(message: str, level: str = "INFO"):
    with get_db() as conn:
        conn.execute("""
            INSERT INTO system_events (message, level, timestamp, epoch)
            VALUES (?, ?, ?, ?)
        """, (message, level, time.strftime("%Y-%m-%d %H:%M:%S"), time.time()))


def get_events(limit=200):
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM system_events ORDER BY epoch DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]


# ── Whitelist Operations ──────────────────────────────────────────────────────

def add_whitelist_db(ip_or_cidr: str, reason: str = "", added_by: str = "analyst") -> bool:
    try:
        with get_db() as conn:
            conn.execute("""
                INSERT INTO whitelist_ips (ip_or_cidr, reason, added_by, created_at)
                VALUES (?, ?, ?, ?)
            """, (ip_or_cidr.strip(), reason, added_by, time.strftime("%Y-%m-%d %H:%M:%S")))
        return True
    except sqlite3.IntegrityError:
        return False


def remove_whitelist_db(item_id_or_ip) -> bool:
    with get_db() as conn:
        if str(item_id_or_ip).isdigit():
            res = conn.execute("DELETE FROM whitelist_ips WHERE id = ?", (int(item_id_or_ip),))
        else:
            res = conn.execute("DELETE FROM whitelist_ips WHERE ip_or_cidr = ?", (str(item_id_or_ip).strip(),))
        return res.rowcount > 0


def get_whitelist_db():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM whitelist_ips ORDER BY created_at DESC").fetchall()
    return [dict(r) for r in rows]


def is_whitelisted_db(ip: str) -> bool:
    if not ip:
        return False
    with get_db() as conn:
        row = conn.execute("SELECT id FROM whitelist_ips WHERE ip_or_cidr = ?", (ip.strip(),)).fetchone()
        if row:
            return True
        # Check CIDRs if any
        cidrs = conn.execute("SELECT ip_or_cidr FROM whitelist_ips WHERE ip_or_cidr LIKE '%/%'").fetchall()
        import ipaddress
        try:
            target_ip = ipaddress.ip_address(ip)
            for c in cidrs:
                try:
                    if target_ip in ipaddress.ip_network(c["ip_or_cidr"], strict=False):
                        return True
                except Exception:
                    pass
        except Exception:
            pass
    return False


# ── Custom Rules Operations ───────────────────────────────────────────────────

def add_custom_rule_db(rule_type: str, name: str, pattern_or_port: str, category: str = "Custom",
                       severity: str = "HIGH", description: str = "") -> int:
    with get_db() as conn:
        cur = conn.execute("""
            INSERT INTO custom_rules (rule_type, name, pattern_or_port, category, severity, description, enabled, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 1, ?)
        """, (rule_type, name, pattern_or_port, category, severity, description, time.strftime("%Y-%m-%d %H:%M:%S")))
        return cur.lastrowid


def get_custom_rules_db():
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM custom_rules ORDER BY created_at DESC").fetchall()
    return [dict(r) for r in rows]


def toggle_custom_rule_db(rule_id: int, enabled: bool) -> bool:
    with get_db() as conn:
        res = conn.execute("UPDATE custom_rules SET enabled = ? WHERE id = ?", (1 if enabled else 0, rule_id))
        return res.rowcount > 0


def delete_custom_rule_db(rule_id: int) -> bool:
    with get_db() as conn:
        res = conn.execute("DELETE FROM custom_rules WHERE id = ?", (rule_id,))
        return res.rowcount > 0


# ── User & Role Management Operations ────────────────────────────────────────

def create_user_db(username: str, password: str, role: str = "Viewer", email: str = "") -> bool:
    from werkzeug.security import generate_password_hash
    try:
        phash = generate_password_hash(password)
        with get_db() as conn:
            conn.execute("""
                INSERT INTO users (username, password_hash, role, email, created_at)
                VALUES (?, ?, ?, ?, ?)
            """, (username.strip(), phash, role.capitalize(), email.strip(), time.strftime("%Y-%m-%d %H:%M:%S")))
        return True
    except sqlite3.IntegrityError:
        return False


def verify_user_credentials_db(username: str, password: str):
    from werkzeug.security import check_password_hash
    with get_db() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username.strip(),)).fetchone()
        if row and check_password_hash(row["password_hash"], password):
            # Update last_login
            conn.execute("UPDATE users SET last_login = ? WHERE id = ?", (time.strftime("%Y-%m-%d %H:%M:%S"), row["id"]))
            u = dict(row)
            u.pop("password_hash", None)
            return u
    return None


def get_users_db():
    with get_db() as conn:
        rows = conn.execute("SELECT id, username, role, email, created_at, last_login FROM users ORDER BY id ASC").fetchall()
    return [dict(r) for r in rows]


def update_user_db(user_id: int, role: str = None, password: str = None, email: str = None) -> bool:
    from werkzeug.security import generate_password_hash
    updates = []
    params = []
    if role:
        updates.append("role = ?"); params.append(role.capitalize())
    if password:
        updates.append("password_hash = ?"); params.append(generate_password_hash(password))
    if email is not None:
        updates.append("email = ?"); params.append(email.strip())

    if not updates:
        return False

    params.append(user_id)
    with get_db() as conn:
        res = conn.execute(f"UPDATE users SET {', '.join(updates)} WHERE id = ?", params)
        return res.rowcount > 0


def delete_user_db(user_id: int) -> bool:
    with get_db() as conn:
        res = conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        return res.rowcount > 0


