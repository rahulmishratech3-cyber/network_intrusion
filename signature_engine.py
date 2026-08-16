"""
NIDS-Nexus Enterprise — Signature Detection Engine
Rule-driven detection loaded from rules/signatures.yaml.
Supports IP blacklists, port rules, payload regex, and severity scoring.
Optionally enriches detections with AbuseIPDB live reputation data.
"""

import re
import time
import threading
import requests
from pathlib import Path

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

from config import (
    RULES_PATH, ABUSEIPDB_API_KEY, ABUSEIPDB_ENABLED
)

# AbuseIPDB cache to avoid hammering the API
_abuse_cache: dict = {}          # ip -> (score, timestamp)
_abuse_cache_ttl = 3600          # 1 hour TTL


class SignatureEngine:
    def __init__(self):
        self.rules = []
        self.blacklisted_ips: set = set()
        self.suspicious_ports: dict = {}     # port -> {name, severity}
        self.payload_patterns: list = []     # [{pattern, name, severity, cve}]
        self._lock = threading.Lock()

        self._load_rules()

    # ── Rule Loading ──────────────────────────────────────────────────────────

    def _load_rules(self):
        """Load detection rules from YAML file."""
        if not HAS_YAML or not RULES_PATH.exists():
            print("[SIG] YAML not available or rules file missing. Using built-in defaults.")
            self._load_defaults()
            return

        try:
            with open(RULES_PATH, "r") as f:
                ruleset = yaml.safe_load(f)

            # IP Blacklist
            self.blacklisted_ips = set(ruleset.get("blacklisted_ips", []))

            # Port Rules
            for rule in ruleset.get("port_rules", []):
                for port in rule.get("ports", []):
                    self.suspicious_ports[int(port)] = {
                        "name": rule["name"],
                        "severity": rule.get("severity", "HIGH"),
                        "description": rule.get("description", "")
                    }

            # Payload Regex Rules
            for rule in ruleset.get("payload_rules", []):
                try:
                    self.payload_patterns.append({
                        "pattern": re.compile(rule["pattern"].encode()
                                              if isinstance(rule["pattern"], str)
                                              else rule["pattern"], re.IGNORECASE),
                        "name":        rule["name"],
                        "category":    rule.get("category", "Unknown"),
                        "severity":    rule.get("severity", "HIGH"),
                        "cve":         rule.get("cve", ""),
                        "description": rule.get("description", "")
                    })
                except re.error as e:
                    print(f"[SIG] Bad regex in rule '{rule.get('name')}': {e}")

            # Load Dynamic Custom Rules from Database
            self._load_db_rules()

            total = (len(self.blacklisted_ips) +
                     len(self.suspicious_ports) +
                     len(self.payload_patterns))
            print(f"[SIG] Loaded {total} rules "
                  f"({len(self.blacklisted_ips)} IPs, "
                  f"{len(self.suspicious_ports)} ports, "
                  f"{len(self.payload_patterns)} payload patterns)")

        except Exception as e:
            print(f"[SIG] Failed to load rules YAML: {e}. Falling back to defaults.")
            self._load_defaults()

    def _load_db_rules(self):
        """Load enabled dynamic custom rules from SQLite."""
        try:
            from database import get_custom_rules_db
            db_rules = get_custom_rules_db()
            for r in db_rules:
                if not r.get("enabled"):
                    continue
                rtype = r.get("rule_type", "").lower()
                val   = r.get("pattern_or_port", "").strip()
                if rtype == "ip":
                    self.blacklisted_ips.add(val)
                elif rtype == "port" and val.isdigit():
                    self.suspicious_ports[int(val)] = {
                        "name": r.get("name", f"Custom Port {val}"),
                        "severity": r.get("severity", "HIGH"),
                        "description": r.get("description", "")
                    }
                elif rtype == "payload":
                    try:
                        pattern = re.compile(val.encode() if isinstance(val, str) else val, re.IGNORECASE)
                        self.payload_patterns.append({
                            "pattern": pattern,
                            "name": r.get("name", "Custom Payload Rule"),
                            "category": r.get("category", "Custom"),
                            "severity": r.get("severity", "HIGH"),
                            "cve": "",
                            "description": r.get("description", "")
                        })
                    except re.error:
                        pass
        except Exception:
            pass

    def reload_rules(self):
        """Thread-safe rule reload."""
        with self._lock:
            self.blacklisted_ips.clear()
            self.suspicious_ports.clear()
            self.payload_patterns.clear()
            self._load_rules()

    def _load_defaults(self):
        """Minimal built-in rules as a fallback."""
        self.blacklisted_ips = {"192.168.1.100", "10.0.0.50", "185.153.196.22"}
        self.suspicious_ports = {
            4444:  {"name": "Metasploit Shell",  "severity": "CRITICAL"},
            31337: {"name": "Back Orifice",      "severity": "CRITICAL"},
            6667:  {"name": "IRC/Botnet C2",     "severity": "HIGH"},
            135:   {"name": "MS-RPC (WannaCry)", "severity": "HIGH"},
            445:   {"name": "SMB (WannaCry)",    "severity": "HIGH"},
        }
        for pattern_info in [
            (b"union.*select",  "SQL Injection",     "HIGH",     "CWE-89"),
            (b"etc/passwd",     "Path Traversal",    "HIGH",     "CWE-22"),
            (b"<script>",       "XSS",               "MEDIUM",   "CWE-79"),
            (b"cmd\\.exe",      "RCE",               "CRITICAL", "CWE-78"),
        ]:
            self.payload_patterns.append({
                "pattern":     re.compile(pattern_info[0], re.IGNORECASE),
                "name":        pattern_info[1],
                "category":    pattern_info[1],
                "severity":    pattern_info[2],
                "cve":         pattern_info[3],
                "description": f"Detected {pattern_info[1]} payload pattern"
            })

    # ── AbuseIPDB Enrichment ──────────────────────────────────────────────────

    def _check_abuseipdb(self, ip: str) -> int:
        """Returns abuse confidence score 0-100. Cached for 1 hour."""
        if not ABUSEIPDB_ENABLED or not ABUSEIPDB_API_KEY:
            return 0

        now = time.time()
        cached = _abuse_cache.get(ip)
        if cached and (now - cached[1]) < _abuse_cache_ttl:
            return cached[0]

        try:
            resp = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90},
                timeout=2
            )
            score = resp.json().get("data", {}).get("abuseConfidenceScore", 0)
        except Exception:
            score = 0

        _abuse_cache[ip] = (score, now)
        return score

    # ── Main Analysis ─────────────────────────────────────────────────────────

    def analyze(self, packet_info: dict) -> tuple[bool, str, str, str]:
        """
        Returns: (is_threat, description, category, severity)
        """
        src_ip   = packet_info.get("src_ip", "")
        dst_ip   = packet_info.get("dst_ip", "")
        src_port = packet_info.get("src_port")
        dst_port = packet_info.get("dst_port")
        payload  = packet_info.get("payload", b"")
        protocol = packet_info.get("protocol", 0)

        # 1. AbuseIPDB enrichment (async-safe, cached)
        abuse_score = self._check_abuseipdb(src_ip)
        if abuse_score >= 80:
            return (True,
                    f"AbuseIPDB score {abuse_score}/100 for {src_ip}",
                    "Reputation Threat",
                    "CRITICAL" if abuse_score >= 90 else "HIGH")

        # 2. IP Blacklist
        if src_ip in self.blacklisted_ips or dst_ip in self.blacklisted_ips:
            bad = src_ip if src_ip in self.blacklisted_ips else dst_ip
            return (True,
                    f"Blacklisted IP detected: {bad}",
                    "IP Blacklist",
                    "CRITICAL")

        # 3. Suspicious Ports
        for port in [src_port, dst_port]:
            if port and int(port) in self.suspicious_ports:
                rule = self.suspicious_ports[int(port)]
                return (True,
                        f"Traffic on {rule['name']} port {port}",
                        "Suspicious Port",
                        rule["severity"])

        # 4. Payload Signatures
        if payload:
            for sig in self.payload_patterns:
                if sig["pattern"].search(payload):
                    cve_note = f" [{sig['cve']}]" if sig["cve"] else ""
                    return (True,
                            f"{sig['name']} payload detected{cve_note}",
                            sig["category"],
                            sig["severity"])

        return False, "", "", ""
