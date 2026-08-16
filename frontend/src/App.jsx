import { useEffect, useState, useRef, useCallback } from 'react';
import { io } from 'socket.io-client';
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid,
  Tooltip as RechartsTooltip, ResponsiveContainer,
  PieChart, Pie, Cell, Legend, BarChart, Bar
} from 'recharts';
import {
  Shield, Activity, AlertTriangle, Radio, Server, Cpu,
  CheckCircle, Terminal, Network, Lock, LogOut, Ban,
  BookOpen, Code2, RefreshCw, Download, Unlock, Eye,
  Zap, Filter, ChevronLeft, ChevronRight, Bell,
  Upload, ShieldCheck, Sliders, Share2, FileText, Plus, Trash2, ToggleLeft, ToggleRight, FileCode, Users
} from 'lucide-react';




const API_BASE  = import.meta.env.VITE_API_BASE || (window.location.hostname === "localhost" ? "http://localhost:5000" : window.location.origin);

const SEVERITY_COLORS = {
  CRITICAL: { bg: "rgba(220,38,38,0.15)", border: "#dc2626", text: "#f87171", badge: "#dc2626" },
  HIGH:     { bg: "rgba(234,88,12,0.15)", border: "#ea580c", text: "#fb923c", badge: "#ea580c" },
  MEDIUM:   { bg: "rgba(202,138,4,0.12)", border: "#ca8a04", text: "#fbbf24", badge: "#ca8a04" },
  LOW:      { bg: "rgba(8,145,178,0.12)", border: "#0891b2", text: "#22d3ee", badge: "#0891b2" },
};
const PIE_COLORS = ["#3b82f6","#8b5cf6","#64748b","#06b6d4","#f59e0b"];

// ─────────────────────────────────────────────────────────────────────────────
//  Helpers
// ─────────────────────────────────────────────────────────────────────────────

function SeverityBadge({ severity }) {
  const c = SEVERITY_COLORS[severity] || SEVERITY_COLORS.LOW;
  return (
    <span style={{
      background: c.bg, border: `1px solid ${c.border}`,
      color: c.text, borderRadius: 6,
      padding: "2px 8px", fontSize: "0.68rem",
      fontWeight: 700, letterSpacing: "0.06em",
      textTransform: "uppercase"
    }}>{severity}</span>
  );
}

function TypeBadge({ type }) {
  const isAnom = type === "Anomaly";
  return (
    <span style={{
      background: isAnom ? "rgba(139,92,246,0.15)" : "rgba(59,130,246,0.15)",
      border: `1px solid ${isAnom ? "#7c3aed" : "#2563eb"}`,
      color: isAnom ? "#a78bfa" : "#60a5fa",
      borderRadius: 6, padding: "2px 8px",
      fontSize: "0.68rem", fontWeight: 700,
      letterSpacing: "0.06em", textTransform: "uppercase"
    }}>{type}</span>
  );
}

async function apiFetch(path, token, opts = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`
    },
    ...opts
  });
  return res;
}

// ─────────────────────────────────────────────────────────────────────────────
//  Login Screen
// ─────────────────────────────────────────────────────────────────────────────

function LoginScreen({ onLogin }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [loading,  setLoading]  = useState(false);
  const [error,    setError]    = useState("");

  const handleSubmit = async (e) => {
    e.preventDefault();
    setLoading(true); setError("");
    try {
      const res  = await fetch(`${API_BASE}/api/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password })
      });
      const data = await res.json();
      if (res.ok) {
        onLogin(data.access_token, data.username, data.role || "Admin");
      } else {
        setError(data.error || "Authentication failed");
      }
    } catch {
      setError("Cannot reach NIDS backend. Is the server running?");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-overlay">
      <div className="cyber-grid" />
      <div className="glow-orb orb-1" /><div className="glow-orb orb-2" />
      <div className="login-card premium-glass">
        <div className="login-logo">
          <img src="/n3rah_logo.svg" alt="N3RAH Enterprise" style={{ width: 110, height: 110, filter: "drop-shadow(0 0 20px rgba(56,189,248,0.4))" }} />
          <h1 style={{ fontSize: "2rem", fontWeight: 800, marginTop: 12, letterSpacing: "-0.02em" }}>
            N3Rah <span style={{ color: "#38bdf8" }}>Enterprise</span>
          </h1>
          <p style={{ color: "#64748b", fontSize: "0.875rem", marginTop: 4 }}>
            Network Intrusion Detection &amp; Prevention System
          </p>
        </div>

        <form onSubmit={handleSubmit} className="login-form">
          <div className="form-group">
            <label>Username</label>
            <input
              id="login-username"
              type="text"
              value={username}
              onChange={e => setUsername(e.target.value)}
              placeholder="admin"
              className="form-input"
              required
            />
          </div>
          <div className="form-group">
            <label>Password</label>
            <input
              id="login-password"
              type="password"
              value={password}
              onChange={e => setPassword(e.target.value)}
              placeholder="••••••••"
              className="form-input"
              required
            />
          </div>
          {error && <div className="login-error">{error}</div>}
          <button id="login-submit" type="submit" className="login-btn" disabled={loading}>
            {loading ? <RefreshCw size={18} className="spin" /> : <Lock size={18} />}
            {loading ? "Authenticating..." : "Access Dashboard"}
          </button>
        </form>

        <div className="login-footer">
          <Shield size={12} /> Secure JWT Session &nbsp;·&nbsp; <Ban size={12} /> Multi-Tenant RBAC
        </div>
      </div>
    </div>
  );
}

// ─────────────────────────────────────────────────────────────────────────────
//  Main App
// ─────────────────────────────────────────────────────────────────────────────

function App() {
  const [token,    setToken]    = useState(() => sessionStorage.getItem("nids_token") || "");
  const [username, setUsername] = useState(() => sessionStorage.getItem("nids_user") || "");
  const [role,     setRole]     = useState(() => sessionStorage.getItem("nids_role") || "Admin");
  const [activeTab, setActiveTab] = useState("dashboard");
  const [socket,   setSocket]   = useState(null);

  // Live stats
  const [totalPackets, setTotalPackets] = useState(0);
  const [sigAlerts,    setSigAlerts]    = useState(0);
  const [anomAlerts,   setAnomAlerts]   = useState(0);
  const [alertsList,   setAlertsList]   = useState([]);
  const [chartData,    setChartData]    = useState(
    Array.from({ length: 30 }, () => ({ size: 0, timestamp: "" }))
  );
  const [protocols,    setProtocols]    = useState({ TCP: 0, UDP: 0, Other: 0 });
  const [ratios,       setRatios]       = useState({ Clean: 0, Threats: 0 });
  const [logs,         setLogs]         = useState([]);
  const [livePackets,  setLivePackets]  = useState([]);
  const [blockedLive,  setBlockedLive]  = useState([]);

  // REST data
  const [dbAlerts,     setDbAlerts]     = useState([]);
  const [dbAlertsTotal, setDbAlertsTotal] = useState(0);
  const [dbAlertPage,  setDbAlertPage]  = useState(1);
  const [blockedIPs,   setBlockedIPs]   = useState([]);
  const [rules,        setRules]        = useState(null);
  const [alertStats,   setAlertStats]   = useState(null);

  // Users & RBAC State
  const [usersList,    setUsersList]    = useState([]);
  const [newUName,     setNewUName]     = useState("");
  const [newUPass,     setNewUPass]     = useState("");
  const [newURole,     setNewURole]     = useState("Analyst");
  const [newUEmail,    setNewUEmail]    = useState("");

  // New Feature States
  const [pcapFile,     setPcapFile]     = useState(null);
  const [pcapReport,   setPcapReport]   = useState(null);
  const [pcapLoading,  setPcapLoading]  = useState(false);
  const [pcapError,    setPcapError]    = useState("");

  const [whitelist,    setWhitelist]    = useState([]);
  const [newWhIp,      setNewWhIp]      = useState("");
  const [newWhReason,  setNewWhReason]  = useState("");

  const [mlConfig,     setMlConfig]     = useState({ model_type: "isolation_forest", contamination: 0.01, is_trained: false });
  const [mlUpdating,   setMlUpdating]   = useState(false);

  const [customRules,  setCustomRules]  = useState([]);
  const [newRType,     setNewRType]     = useState("payload");
  const [newRName,     setNewRName]     = useState("");
  const [newRVal,      setNewRVal]      = useState("");
  const [newRCat,      setNewRCat]      = useState("Custom");
  const [newRSev,      setNewRSev]      = useState("HIGH");
  const [newRDesc,     setNewRDesc]     = useState("");

  const [importJson,   setImportJson]   = useState("");
  const [syncMsg,      setSyncMsg]      = useState("");

  // Filters
  const [filterSeverity, setFilterSeverity] = useState("");
  const [filterType,     setFilterType]     = useState("");


  const logsEndRef    = useRef(null);
  const trafficEndRef = useRef(null);

  // ── Auth ────────────────────────────────────────────────────────────────────
  const handleLogin = useCallback((tok, user, userRole) => {
    setToken(tok); setUsername(user); setRole(userRole || "Admin");
    sessionStorage.setItem("nids_token", tok);
    sessionStorage.setItem("nids_user", user);
    sessionStorage.setItem("nids_role", userRole || "Admin");
  }, []);

  const handleLogout = useCallback(() => {
    setToken(""); setUsername(""); setRole("Admin");
    sessionStorage.removeItem("nids_token");
    sessionStorage.removeItem("nids_user");
    sessionStorage.removeItem("nids_role");
    if (socket) socket.close();
  }, [socket]);

  // ── WebSocket setup ─────────────────────────────────────────────────────────
  useEffect(() => {
    if (!token) return;
    const sock = io(API_BASE, { query: { token } });
    setSocket(sock);

    sock.on("traffic_stat", data => {
      setTotalPackets(p => p + data.count);
      setChartData(prev => {
        const n = [...prev, { size: data.size, timestamp: data.timestamp }];
        if (n.length > 30) n.shift();
        return n;
      });
      if (data.protocols) setProtocols(p => ({
        TCP: p.TCP + data.protocols.TCP,
        UDP: p.UDP + data.protocols.UDP,
        Other: p.Other + data.protocols.Other,
      }));
      if (data.ratios) setRatios(p => ({
        Clean: p.Clean + data.ratios.Clean,
        Threats: p.Threats + data.ratios.Threats,
      }));
    });

    sock.on("new_alert", alert => {
      if (alert.type === "Signature") setSigAlerts(p => p + 1);
      else if (alert.type === "Anomaly") setAnomAlerts(p => p + 1);
      setAlertsList(prev => [alert, ...prev].slice(0, 100));
    });

    sock.on("system_log", log => setLogs(prev => [...prev, log].slice(-300)));
    sock.on("live_packet", pkt => setLivePackets(prev => [...prev, pkt].slice(-200)));
    sock.on("ip_blocked",  data => setBlockedLive(prev => [data, ...prev].slice(0, 50)));

    return () => sock.close();
  }, [token]);

  // ── REST data fetchers ───────────────────────────────────────────────────────
  const fetchDbAlerts = useCallback(async (page = 1) => {
    if (!token) return;
    const params = new URLSearchParams({
      page, per_page: 25,
      ...(filterSeverity && { severity: filterSeverity }),
      ...(filterType     && { type: filterType }),
    });
    const res = await apiFetch(`/api/alerts?${params}`, token);
    if (res.ok) {
      const data = await res.json();
      setDbAlerts(data.data);
      setDbAlertsTotal(data.total);
      setDbAlertPage(page);
    }
  }, [token, filterSeverity, filterType]);

  const fetchBlockedIPs = useCallback(async () => {
    if (!token) return;
    const res = await apiFetch("/api/blocked-ips", token);
    if (res.ok) setBlockedIPs(await res.json());
  }, [token]);

  const fetchRules = useCallback(async () => {
    if (!token || rules) return;
    const res = await apiFetch("/api/rules", token);
    if (res.ok) setRules(await res.json());
  }, [token, rules]);

  const fetchStats = useCallback(async () => {
    if (!token) return;
    const res = await apiFetch("/api/stats", token);
    if (res.ok) setAlertStats(await res.json());
  }, [token]);

  const fetchWhitelist = useCallback(async () => {
    if (!token) return;
    const res = await apiFetch("/api/whitelist", token);
    if (res.ok) setWhitelist(await res.json());
  }, [token]);

  const fetchMlConfig = useCallback(async () => {
    if (!token) return;
    const res = await apiFetch("/api/ml/config", token);
    if (res.ok) setMlConfig(await res.json());
  }, [token]);

  const fetchCustomRules = useCallback(async () => {
    if (!token) return;
    const res = await apiFetch("/api/custom-rules", token);
    if (res.ok) setCustomRules(await res.json());
  }, [token]);

  const fetchUsers = useCallback(async () => {
    if (!token || role !== "Admin") return;
    const res = await apiFetch("/api/users", token);
    if (res.ok) setUsersList(await res.json());
  }, [token, role]);

  useEffect(() => {
    if (activeTab === "history")      { fetchDbAlerts(1); fetchStats(); }
    if (activeTab === "blocked")      fetchBlockedIPs();
    if (activeTab === "rules")        fetchRules();
    if (activeTab === "whitelist")    fetchWhitelist();
    if (activeTab === "ml_tuning")    fetchMlConfig();
    if (activeTab === "custom_rules") fetchCustomRules();
    if (activeTab === "users")        fetchUsers();
  }, [activeTab, fetchDbAlerts, fetchBlockedIPs, fetchRules, fetchStats, fetchWhitelist, fetchMlConfig, fetchCustomRules, fetchUsers]);



  useEffect(() => {
    if (activeTab === "history") fetchDbAlerts(1);
  }, [filterSeverity, filterType]);

  // Auto-scroll logs
  useEffect(() => {
    if (activeTab === "logs") {
      logsEndRef.current?.scrollIntoView({ behavior: "smooth" });
      trafficEndRef.current?.scrollIntoView({ behavior: "smooth" });
    }
  }, [logs, livePackets, activeTab]);

  // ── Actions ──────────────────────────────────────────────────────────────────
  const blockIp = async (ip) => {
    if (!ip || ip === "*") return;
    if (!window.confirm(`Block ${ip} at system firewall level?`)) return;
    await apiFetch("/api/block-ip", token, {
      method: "POST",
      body: JSON.stringify({ ip, reason: "Manual block from dashboard", severity: "HIGH" })
    });
    fetchBlockedIPs();
  };

  const unblockIp = async (ip) => {
    await apiFetch(`/api/block-ip/${ip}`, token, { method: "DELETE" });
    fetchBlockedIPs();
  };

  const exportAlerts = async (fmt) => {
    const res = await apiFetch(`/api/alerts/export?format=${fmt}`, token);
    const blob = await res.blob();
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement("a");
    a.href     = url;
    a.download = `nids_alerts.${fmt}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportLogs = () => {
    const text = logs.map(l => `[${l.timestamp}] ${l.message}`).join("\n");
    const blob = new Blob([text], { type: "text/plain" });
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement("a");
    a.href = url; a.download = "nids_engine_logs.txt"; a.click();
    URL.revokeObjectURL(url);
  };

  // ── New Feature Handlers ───────────────────────────────────────────────────
  const handlePcapUpload = async (e) => {
    e.preventDefault();
    if (!pcapFile) return;
    setPcapLoading(true); setPcapError(""); setPcapReport(null);
    const formData = new FormData();
    formData.append("file", pcapFile);
    try {
      const res = await fetch(`${API_BASE}/api/pcap/upload`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        body: formData
      });
      const data = await res.json();
      if (res.ok) setPcapReport(data);
      else setPcapError(data.error || "Failed to analyze PCAP file");
    } catch {
      setPcapError("Network error while uploading PCAP file");
    } finally {
      setPcapLoading(false);
    }
  };

  const handleAddWhitelist = async (e) => {
    e.preventDefault();
    if (!newWhIp) return;
    const res = await apiFetch("/api/whitelist", token, {
      method: "POST",
      body: JSON.stringify({ ip_or_cidr: newWhIp, reason: newWhReason || "Manual Whitelist" })
    });
    if (res.ok) {
      setNewWhIp(""); setNewWhReason("");
      fetchWhitelist();
    }
  };

  const handleRemoveWhitelist = async (id) => {
    const res = await apiFetch(`/api/whitelist/${id}`, token, { method: "DELETE" });
    if (res.ok) fetchWhitelist();
  };

  const handleUpdateMlConfig = async (mtype, contam) => {
    setMlUpdating(true);
    const res = await apiFetch("/api/ml/config", token, {
      method: "POST",
      body: JSON.stringify({ model_type: mtype, contamination: parseFloat(contam) })
    });
    if (res.ok) {
      const data = await res.json();
      setMlConfig(data);
    }
    setMlUpdating(false);
  };

  const handleAddCustomRule = async (e) => {
    e.preventDefault();
    if (!newRName || !newRVal) return;
    const res = await apiFetch("/api/custom-rules", token, {
      method: "POST",
      body: JSON.stringify({
        rule_type: newRType, name: newRName, pattern_or_port: newRVal,
        category: newRCat, severity: newRSev, description: newRDesc
      })
    });
    if (res.ok) {
      setNewRName(""); setNewRVal(""); setNewRDesc("");
      fetchCustomRules();
    }
  };

  const handleToggleCustomRule = async (id, currentEnabled) => {
    await apiFetch(`/api/custom-rules/${id}/toggle`, token, {
      method: "PUT",
      body: JSON.stringify({ enabled: !currentEnabled })
    });
    fetchCustomRules();
  };

  const handleDeleteCustomRule = async (id) => {
    await apiFetch(`/api/custom-rules/${id}`, token, { method: "DELETE" });
    fetchCustomRules();
  };

  const handleExportThreatIntel = async () => {
    const res = await apiFetch("/api/threat-intel/export", token);
    if (res.ok) {
      const data = await res.json();
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url; a.download = "nids_stix_threat_bundle.json"; a.click();
      URL.revokeObjectURL(url);
    }
  };

  const handleImportThreatIntel = async () => {
    if (!importJson) return;
    setSyncMsg("Importing threat feed...");
    try {
      let parsed = JSON.parse(importJson);
      let ips = Array.isArray(parsed) ? parsed : (parsed.ips || parsed.objects || []);
      const res = await apiFetch("/api/threat-intel/import", token, {
        method: "POST",
        body: JSON.stringify({ ips })
      });
      if (res.ok) {
        const data = await res.json();
        setSyncMsg(`Successfully imported ${data.imported_count} threat indicators!`);
        fetchBlockedIPs();
      } else {
        setSyncMsg("Import failed. Check JSON format.");
      }
    } catch {
      setSyncMsg("Invalid JSON format.");
    }
  };

  const handleCreateUser = async (e) => {
    e.preventDefault();
    if (!newUName || !newUPass) return;
    const res = await apiFetch("/api/users", token, {
      method: "POST",
      body: JSON.stringify({ username: newUName, password: newUPass, role: newURole, email: newUEmail })
    });
    if (res.ok) {
      setNewUName(""); setNewUPass(""); setNewUEmail("");
      fetchUsers();
    }
  };

  const handleDeleteUser = async (id) => {
    const res = await apiFetch(`/api/users/${id}`, token, { method: "DELETE" });
    if (res.ok) fetchUsers();
  };



  // ── Derived ──────────────────────────────────────────────────────────────────
  const getThreatProps = () => {
    if (sigAlerts > 10 || anomAlerts > 20)
      return { level: "CRITICAL", color: "#ef4444" };
    if (sigAlerts > 0 || anomAlerts > 5)
      return { level: "ELEVATED", color: "#f59e0b" };
    return { level: "SECURE", color: "#10b981" };
  };
  const threat = getThreatProps();

  const protocolData = [
    { name: "TCP",   value: protocols.TCP },
    { name: "UDP",   value: protocols.UDP },
    { name: "Other", value: protocols.Other },
  ];
  const ratioData = [
    { name: "Clean",   value: ratios.Clean },
    { name: "Threats", value: ratios.Threats },
  ];

  // ── Anomaly category breakdown for bar chart ─────────────────────────────
  const anomalyCategories = alertsList
    .filter(a => a.type === "Anomaly")
    .reduce((acc, a) => {
      const cat = a.category || "Unknown";
      acc[cat] = (acc[cat] || 0) + 1;
      return acc;
    }, {});
  const anomalyBarData = Object.entries(anomalyCategories)
    .map(([name, count]) => ({ name: name.replace(" / ", "/"), count }))
    .sort((a, b) => b.count - a.count);

  if (!token) return <LoginScreen onLogin={handleLogin} />;

  // ─────────────────────────────────────────────────────────────────────────
  //  Render
  // ─────────────────────────────────────────────────────────────────────────
  return (
    <div className="app-container">
      <div className="cyber-grid" />
      <div className="glow-orb orb-1" /><div className="glow-orb orb-2" />

      {/* Sidebar */}
      <nav className="h-sidebar premium-glass">
        <div className="logo">
          <img src="/n3rah_logo.svg" alt="N3RAH Logo" style={{ width: 44, height: 44, objectFit: "contain", filter: "drop-shadow(0 0 12px rgba(56,189,248,0.3))" }} />
          <div className="logo-text">
            <h2>N3Rah<span className="accent"></span></h2>
            <p className="subtitle">Enterprise Edition</p>
          </div>
        </div>

        <div className="nav-links">
          <div className="nav-section-title">Core Operations</div>
          {[
            ["dashboard",    "Dashboard",       <Activity size={18} />],
            ["pcap",         "PCAP Analysis",   <FileText size={18} />],
            ["history",      "Alert History",   <BookOpen size={18} />],
            ["blocked",      "Blocked IPs",     <Ban size={18} />],
          ].map(([tab, label, icon]) => (
            <button key={tab} id={`nav-${tab}`} className={`nav-btn ${activeTab === tab ? "active" : ""}`} onClick={() => setActiveTab(tab)}>
              {icon} <span>{label}</span>
            </button>
          ))}

          <div className="nav-section-title">Security Engines</div>
          {[
            ["whitelist",    "IP Whitelist",    <ShieldCheck size={18} />],
            ["ml_tuning",    "AI Tuning",       <Sliders size={18} />],
            ["custom_rules", "Custom Rules",    <FileCode size={18} />],
            ["anomalies",    "Anomaly Hub",     <Zap size={18} />],
            ["threats",      "Threat Intel",    <AlertTriangle size={18} />],
            ["rules",        "Rules Manager",   <Eye size={18} />],
          ].map(([tab, label, icon]) => (
            <button key={tab} id={`nav-${tab}`} className={`nav-btn ${activeTab === tab ? "active" : ""}`} onClick={() => setActiveTab(tab)}>
              {icon} <span>{label}</span>
            </button>
          ))}

          <div className="nav-section-title">Administration</div>
          {[
            ["intel_sync",   "Intel Sync",      <Share2 size={18} />],
            ...(role === "Admin" ? [["users", "Users & Roles", <Users size={18} />]] : []),
            ["logs",         "Logs & Traffic",  <Terminal size={18} />],
            ["api",          "API Explorer",    <Code2 size={18} />],
          ].map(([tab, label, icon]) => (
            <button key={tab} id={`nav-${tab}`} className={`nav-btn ${activeTab === tab ? "active" : ""}`} onClick={() => setActiveTab(tab)}>
              {icon} <span>{label}</span>
            </button>
          ))}
        </div>

        <div className="sidebar-bottom">
          <div className="status-box">
            <div className="pulse-dot" />
            <div>
              <h4>Engine Status</h4>
              <p className="status-text">Active &amp; Sniffing</p>
            </div>
          </div>
          <div className="user-box">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <div>
                <div style={{ fontSize: "0.72rem", color: "var(--text-muted)" }}>Signed in as</div>
                <div style={{ fontWeight: 700, fontSize: "0.88rem", color: "#f8fafc" }}>{username}</div>
              </div>
              <span style={{
                fontSize: "0.68rem", fontWeight: 700, padding: "2px 8px", borderRadius: "1rem",
                background: role === "Admin" ? "rgba(236,72,153,0.15)" : role === "Analyst" ? "rgba(56,189,248,0.15)" : "rgba(16,185,129,0.15)",
                color: role === "Admin" ? "#ec4899" : role === "Analyst" ? "#38bdf8" : "#10b981",
                border: `1px solid ${role === "Admin" ? "#ec4899" : role === "Analyst" ? "#38bdf8" : "#10b981"}`
              }}>
                {role}
              </span>
            </div>
            <button id="logout-btn" onClick={handleLogout} className="logout-btn">
              <LogOut size={13} /> Sign Out
            </button>
          </div>
        </div>
      </nav>


      {/* Main Content */}
      <main className="main-stage">
        <header className="top-bar premium-glass">
          <h1>
            {{ dashboard: "Real-Time Operations",
               pcap: "Offline PCAP Forensic Analysis",
               whitelist: "IP Whitelist & Bypass Registry",
               ml_tuning: "Machine Learning Sensitivity & Algorithm Tuning",
               custom_rules: "Dynamic Signature Rules Manager",
               intel_sync: "Threat Intelligence Sharing & Sync",
               users: "Customer Account & Role Management (RBAC)",
               threats: "Threat Intelligence",
               anomalies: "Anomaly Detection Hub", history: "Alert History",
               blocked: "Blocked IP Registry", rules: "Detection Rules Manager",
               logs: "Diagnostic Logs & Traffic", api: "REST API Explorer"
             }[activeTab] || "Dashboard"}
          </h1>


          <div className="top-actions">
            <span className="threat-badge" style={{
              color: threat.color,
              border: `1px solid ${threat.color}`,
              background: `${threat.color}22`,
              display: "flex", alignItems: "center", gap: 6,
              padding: "6px 14px", borderRadius: 8,
              fontSize: "0.8rem", fontWeight: 700, letterSpacing: "0.06em"
            }}>
              {threat.level === "SECURE" ? <CheckCircle size={16} /> : <AlertTriangle size={16} />}
              {threat.level}
            </span>
            {blockedLive.length > 0 && (
              <span style={{
                background: "rgba(220,38,38,0.15)", border: "1px solid #dc2626",
                color: "#f87171", padding: "6px 14px", borderRadius: 8,
                fontSize: "0.75rem", fontWeight: 700
              }}>
                <Bell size={14} style={{ display: "inline", marginRight: 4 }} />
                {blockedLive.length} Auto-Blocked
              </span>
            )}
          </div>
        </header>

        <div className="tab-content">

          {/* ── Dashboard ── */}
          {activeTab === "dashboard" && (
            <div className="fade-in">
              <section className="kpi-row">
                {[
                  { icon: <Server size={28} />, label: "Total Packets",       val: totalPackets.toLocaleString(), color: "blue" },
                  { icon: <Shield size={28} />, label: "Signature Matches",    val: sigAlerts,  color: "red" },
                  { icon: <Zap size={28} />,    label: "Anomaly Detections",   val: anomAlerts, color: "purple" },
                  { icon: <Ban size={28} />,    label: "IPs Auto-Blocked",     val: blockedLive.length, color: "orange" },
                ].map(({ icon, label, val, color }) => (
                  <div key={label} className="kpi-card premium-glass">
                    <div className={`kpi-icon ${color}`}>{icon}</div>
                    <div className="kpi-data">
                      <p className="kpi-label">{label}</p>
                      <h3 className="kpi-val">{val}</h3>
                    </div>
                  </div>
                ))}
              </section>

              <section className="dash-grid">
                <div className="chart-panel premium-glass">
                  <div className="panel-header">
                    <h3><Radio size={18} className="text-primary pulse" /> Live Traffic Volume (Bytes/s)</h3>
                  </div>
                  <div className="chart-wrapper">
                    <ResponsiveContainer width="100%" height="100%">
                      <LineChart data={chartData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" vertical={false} />
                        <XAxis dataKey="timestamp" hide />
                        <YAxis stroke="#64748b" tick={{ fill: "#64748b", fontSize: 12 }} axisLine={false} tickLine={false} />
                        <RechartsTooltip contentStyle={{ backgroundColor: "rgba(15,23,42,0.95)", borderColor: "rgba(59,130,246,0.3)", borderRadius: 8, color: "#fff" }} />
                        <Line type="monotone" dataKey="size" stroke="#3b82f6" strokeWidth={3} dot={false} isAnimationActive={false} />
                      </LineChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                <div className="mini-alerts premium-glass">
                  <div className="panel-header">
                    <h3><AlertTriangle size={18} style={{ color: "#f59e0b" }} /> Recent Intrusions</h3>
                    <button className="text-btn" onClick={() => setActiveTab("threats")}>View All</button>
                  </div>
                  <div className="alerts-feed flex-col">
                    {alertsList.slice(0, 6).map((alert, idx) => (
                      <div key={idx} className="alert-row" style={{
                        background: SEVERITY_COLORS[alert.severity]?.bg || "rgba(255,255,255,0.03)",
                        borderLeft: `3px solid ${SEVERITY_COLORS[alert.severity]?.border || "#64748b"}`,
                        padding: "10px 12px", borderRadius: 8, marginBottom: 6
                      }}>
                        <div className="alert-top">
                          <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                            <TypeBadge type={alert.type} />
                            <SeverityBadge severity={alert.severity} />
                          </div>
                          <span className="time">{alert.timestamp}</span>
                        </div>
                        <p className="desc" style={{ fontSize: "0.8rem", margin: "4px 0" }}>{alert.description}</p>
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                          <code className="ips">{alert.source} &rarr; {alert.destination}</code>
                          <button onClick={() => blockIp(alert.src_ip)} className="block-btn-sm">Block</button>
                        </div>
                      </div>
                    ))}
                    {alertsList.length === 0 && <span className="empty-msg">No threats detected</span>}
                  </div>
                </div>
              </section>
            </div>
          )}

          {/* ── Threat Intel (Signature) ── */}
          {activeTab === "threats" && (
            <div className="fade-in intel-grid">
              <div className="intel-left">
                <div className="pie-panel premium-glass">
                  <div className="panel-header"><h3><Network size={18} /> Protocol Distribution</h3></div>
                  <div className="chart-wrapper-ctr">
                    <ResponsiveContainer width="100%" height={240}>
                      <PieChart>
                        <Pie data={protocolData} cx="50%" cy="50%" innerRadius={65} outerRadius={85} paddingAngle={5} dataKey="value">
                          {protocolData.map((_, i) => <Cell key={i} fill={PIE_COLORS[i]} />)}
                        </Pie>
                        <RechartsTooltip contentStyle={{ backgroundColor: "#0f172a", border: "1px solid rgba(255,255,255,0.1)" }} />
                        <Legend verticalAlign="bottom" wrapperStyle={{ paddingTop: 16 }} />
                      </PieChart>
                    </ResponsiveContainer>
                  </div>
                </div>
                <div className="pie-panel premium-glass">
                  <div className="panel-header"><h3><Shield size={18} /> Clean vs Threat</h3></div>
                  <div className="chart-wrapper-ctr">
                    <ResponsiveContainer width="100%" height={240}>
                      <PieChart>
                        <Pie data={ratioData} cx="50%" cy="50%" innerRadius={65} outerRadius={85} paddingAngle={5} dataKey="value">
                          <Cell fill="#10b981" /><Cell fill="#ef4444" />
                        </Pie>
                        <RechartsTooltip contentStyle={{ backgroundColor: "#0f172a", border: "1px solid rgba(255,255,255,0.1)" }} />
                        <Legend verticalAlign="bottom" wrapperStyle={{ paddingTop: 16 }} />
                      </PieChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              </div>

              <div className="intel-right premium-glass">
                <div className="panel-header">
                  <h3><AlertTriangle size={18} /> Full Threat Feed</h3>
                  <span className="badge-count">{alertsList.length} Live</span>
                </div>
                <div className="alerts-feed full flex-col">
                  {alertsList.map((alert, idx) => (
                    <div key={idx} className="alert-row" style={{
                      background: SEVERITY_COLORS[alert.severity]?.bg || "rgba(255,255,255,0.03)",
                      borderLeft: `3px solid ${SEVERITY_COLORS[alert.severity]?.border || "#64748b"}`,
                      padding: "10px 14px", borderRadius: 8, marginBottom: 6
                    }}>
                      <div className="alert-top">
                        <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                          <TypeBadge type={alert.type} />
                          <SeverityBadge severity={alert.severity} />
                          {alert.category && <span style={{ color: "#94a3b8", fontSize: "0.72rem" }}>{alert.category}</span>}
                        </div>
                        <span className="time">{alert.timestamp}</span>
                      </div>
                      <p className="desc">{alert.description}</p>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: 6 }}>
                        <code className="ips">{alert.source} &rarr; {alert.destination}</code>
                        <button onClick={() => blockIp(alert.src_ip)} className="block-btn-sm">Block IP</button>
                      </div>
                    </div>
                  ))}
                  {alertsList.length === 0 && <span className="empty-msg">No threats detected.</span>}
                </div>
              </div>
            </div>
          )}

          {/* ── Anomaly Hub ── */}
          {activeTab === "anomalies" && (
            <div className="fade-in">
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "1.5rem", marginBottom: "1.5rem" }}>
                <div className="premium-glass" style={{ padding: "1.5rem", borderRadius: 16 }}>
                  <div className="panel-header"><h3><Zap size={18} style={{ color: "#a78bfa" }} /> Anomaly Category Breakdown</h3></div>
                  {anomalyBarData.length > 0 ? (
                    <ResponsiveContainer width="100%" height={220}>
                      <BarChart data={anomalyBarData} margin={{ top: 10, right: 10, left: -20, bottom: 40 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.05)" />
                        <XAxis dataKey="name" tick={{ fill: "#64748b", fontSize: 10 }} angle={-30} textAnchor="end" />
                        <YAxis tick={{ fill: "#64748b", fontSize: 12 }} />
                        <RechartsTooltip contentStyle={{ backgroundColor: "#0f172a", borderColor: "rgba(139,92,246,0.3)", color: "#fff", borderRadius: 8 }} />
                        <Bar dataKey="count" fill="#8b5cf6" radius={[4, 4, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  ) : (
                    <div style={{ color: "#64748b", textAlign: "center", padding: "3rem 0" }}>No anomaly data yet — traffic analysis in progress</div>
                  )}
                </div>

                <div className="premium-glass" style={{ padding: "1.5rem", borderRadius: 16 }}>
                  <div className="panel-header"><h3><Activity size={18} /> Detector Reference</h3></div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 8, maxHeight: 300, overflowY: "auto" }}>
                    {[
                      ["DoS/DDoS Flood",          "CRITICAL", ">200 pkt/10s"],
                      ["Port Scan",                "HIGH",     ">15 ports/30s"],
                      ["Brute Force",              "HIGH",     ">10 attempts/60s"],
                      ["C2 Beaconing",             "HIGH",     "IAT variance <25ms²"],
                      ["Data Exfiltration",        "CRITICAL", ">10MB/60s"],
                      ["Slow Loris / SYN Flood",   "HIGH",     ">25 SYN/30s"],
                      ["Payload Entropy Anomaly",  "MEDIUM",   "Entropy >7.5 bits/byte"],
                      ["Protocol Abuse",           "MEDIUM",   "UDP on TCP-only port"],
                      ["Large Packet Bombing",     "HIGH",     ">8000B single packet"],
                      ["ML Neural Anomaly",        "HIGH",     "IsolationForest score <-0.5"],
                    ].map(([name, sev, rule]) => (
                      <div key={name} style={{
                        display: "flex", justifyContent: "space-between", alignItems: "center",
                        padding: "8px 12px", borderRadius: 8,
                        background: "rgba(255,255,255,0.03)",
                        border: "1px solid rgba(255,255,255,0.06)"
                      }}>
                        <div>
                          <div style={{ fontSize: "0.82rem", fontWeight: 600 }}>{name}</div>
                          <div style={{ fontSize: "0.7rem", color: "#64748b" }}>{rule}</div>
                        </div>
                        <SeverityBadge severity={sev} />
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              <div className="premium-glass" style={{ padding: "1.5rem", borderRadius: 16 }}>
                <div className="panel-header">
                  <h3><Zap size={18} style={{ color: "#a78bfa" }} /> Live Anomaly Feed</h3>
                  <span className="badge-count">{alertsList.filter(a => a.type === "Anomaly").length} Detections</span>
                </div>
                <div className="alerts-feed full flex-col">
                  {alertsList.filter(a => a.type === "Anomaly").map((alert, idx) => (
                    <div key={idx} style={{
                      background: SEVERITY_COLORS[alert.severity]?.bg || "rgba(139,92,246,0.08)",
                      borderLeft: `3px solid ${SEVERITY_COLORS[alert.severity]?.border || "#7c3aed"}`,
                      padding: "10px 14px", borderRadius: 8, marginBottom: 6
                    }}>
                      <div className="alert-top">
                        <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                          <SeverityBadge severity={alert.severity} />
                          <span style={{ color: "#a78bfa", fontSize: "0.78rem", fontWeight: 600 }}>
                            {alert.category}
                          </span>
                        </div>
                        <span className="time">{alert.timestamp}</span>
                      </div>
                      <p className="desc">{alert.description}</p>
                      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: 6 }}>
                        <code className="ips">{alert.src_ip} &rarr; {alert.dst_ip}</code>
                        <button onClick={() => blockIp(alert.src_ip)} className="block-btn-sm">Block</button>
                      </div>
                    </div>
                  ))}
                  {alertsList.filter(a => a.type === "Anomaly").length === 0 && (
                    <span className="empty-msg">No anomalies detected yet — detectors are active</span>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* ── Alert History (DB) ── */}
          {activeTab === "history" && (
            <div className="fade-in" style={{ display: "flex", flexDirection: "column", gap: "1.5rem" }}>
              {alertStats && (
                <section className="kpi-row">
                  {[
                    { label: "Total Alerts",    val: alertStats.total },
                    { label: "Last 24h",        val: alertStats.recent_24h },
                    { label: "Critical",        val: alertStats.by_severity?.CRITICAL || 0 },
                    { label: "High",            val: alertStats.by_severity?.HIGH || 0 },
                  ].map(({ label, val }) => (
                    <div key={label} className="kpi-card premium-glass">
                      <div className="kpi-data">
                        <p className="kpi-label">{label}</p>
                        <h3 className="kpi-val">{val}</h3>
                      </div>
                    </div>
                  ))}
                </section>
              )}

              <div className="premium-glass" style={{ padding: "1.5rem", borderRadius: 16 }}>
                <div className="panel-header" style={{ flexWrap: "wrap", gap: "1rem" }}>
                  <h3><BookOpen size={18} /> Persistent Alert Log</h3>
                  <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                    <select id="filter-severity" value={filterSeverity} onChange={e => setFilterSeverity(e.target.value)} className="filter-select">
                      <option value="">All Severities</option>
                      {["CRITICAL","HIGH","MEDIUM","LOW"].map(s => <option key={s} value={s}>{s}</option>)}
                    </select>
                    <select id="filter-type" value={filterType} onChange={e => setFilterType(e.target.value)} className="filter-select">
                      <option value="">All Types</option>
                      <option value="Signature">Signature</option>
                      <option value="Anomaly">Anomaly</option>
                    </select>
                    <button onClick={() => fetchDbAlerts(1)} className="icon-btn"><RefreshCw size={16} /></button>
                    <button onClick={() => exportAlerts("csv")} className="icon-btn"><Download size={16} /> CSV</button>
                    <button onClick={() => exportAlerts("json")} className="icon-btn"><Download size={16} /> JSON</button>
                  </div>
                </div>

                <div className="db-table-wrap">
                  <table className="db-table">
                    <thead>
                      <tr>
                        <th>ID</th><th>Type</th><th>Category</th><th>Severity</th>
                        <th>Source IP</th><th>Description</th><th>Timestamp</th><th>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {dbAlerts.map(a => (
                        <tr key={a.id}>
                          <td style={{ color: "#64748b" }}>#{a.id}</td>
                          <td><TypeBadge type={a.type} /></td>
                          <td style={{ fontSize: "0.78rem", color: "#94a3b8" }}>{a.category}</td>
                          <td><SeverityBadge severity={a.severity} /></td>
                          <td><code style={{ fontSize: "0.78rem" }}>{a.src_ip}</code></td>
                          <td style={{ fontSize: "0.78rem", maxWidth: 260, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={a.description}>{a.description}</td>
                          <td style={{ fontSize: "0.72rem", color: "#64748b" }}>{a.timestamp}</td>
                          <td><button onClick={() => blockIp(a.src_ip)} className="block-btn-sm">Block</button></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {dbAlerts.length === 0 && <div className="empty-msg" style={{ padding: "2rem" }}>No alerts in database yet</div>}
                </div>

                {/* Pagination */}
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: 12 }}>
                  <span style={{ fontSize: "0.8rem", color: "#64748b" }}>
                    Total: {dbAlertsTotal} alerts
                  </span>
                  <div style={{ display: "flex", gap: 8 }}>
                    <button onClick={() => fetchDbAlerts(dbAlertPage - 1)} disabled={dbAlertPage <= 1} className="icon-btn">
                      <ChevronLeft size={16} />
                    </button>
                    <span style={{ padding: "4px 12px", fontSize: "0.8rem" }}>Page {dbAlertPage}</span>
                    <button onClick={() => fetchDbAlerts(dbAlertPage + 1)}
                      disabled={dbAlertPage * 25 >= dbAlertsTotal} className="icon-btn">
                      <ChevronRight size={16} />
                    </button>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* ── Blocked IPs ── */}
          {activeTab === "blocked" && (
            <div className="fade-in">
              <div className="premium-glass" style={{ padding: "1.5rem", borderRadius: 16 }}>
                <div className="panel-header">
                  <h3><Ban size={18} style={{ color: "#ef4444" }} /> Blocked IP Registry</h3>
                  <button onClick={fetchBlockedIPs} className="icon-btn"><RefreshCw size={16} /></button>
                </div>
                <div className="db-table-wrap">
                  <table className="db-table">
                    <thead>
                      <tr><th>IP Address</th><th>Severity</th><th>Reason</th><th>Blocked At</th><th>Blocked By</th><th>Status</th><th>Action</th></tr>
                    </thead>
                    <tbody>
                      {blockedIPs.map(b => (
                        <tr key={b.id}>
                          <td><code>{b.ip}</code></td>
                          <td><SeverityBadge severity={b.severity || "HIGH"} /></td>
                          <td style={{ fontSize: "0.78rem", color: "#94a3b8", maxWidth: 200, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{b.reason}</td>
                          <td style={{ fontSize: "0.72rem", color: "#64748b" }}>{b.blocked_at}</td>
                          <td style={{ fontSize: "0.72rem", color: "#94a3b8" }}>{b.blocked_by}</td>
                          <td>
                            {b.unblocked_at
                              ? <span style={{ color: "#10b981", fontSize: "0.72rem" }}>Unblocked</span>
                              : <span style={{ color: "#ef4444", fontSize: "0.72rem" }}>● Active</span>}
                          </td>
                          <td>
                            {!b.unblocked_at && (
                              <button onClick={() => unblockIp(b.ip)} className="unblock-btn">
                                <Unlock size={12} /> Unblock
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {blockedIPs.length === 0 && <div className="empty-msg" style={{ padding: "2rem" }}>No blocked IPs</div>}
                </div>
              </div>
            </div>
          )}

          {/* ── Rules Manager ── */}
          {activeTab === "rules" && (
            <div className="fade-in" style={{ display: "flex", flexDirection: "column", gap: "1.5rem" }}>
              {!rules ? (
                <div style={{ color: "#64748b", textAlign: "center", padding: "3rem" }}>
                  <RefreshCw size={32} className="spin" style={{ marginBottom: 12 }} />
                  <br />Loading rules from engine...
                </div>
              ) : (
                <>
                  <div className="premium-glass" style={{ padding: "1.5rem", borderRadius: 16 }}>
                    <div className="panel-header">
                      <h3><Zap size={18} style={{ color: "#a78bfa" }} /> Anomaly Detectors ({rules.anomaly_detectors?.length})</h3>
                    </div>
                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10, marginTop: 12 }}>
                      {rules.anomaly_detectors?.map(d => (
                        <div key={d.name} style={{
                          display: "flex", justifyContent: "space-between", alignItems: "center",
                          padding: "10px 14px", borderRadius: 10,
                          background: "rgba(255,255,255,0.03)", border: "1px solid rgba(255,255,255,0.07)"
                        }}>
                          <div>
                            <div style={{ fontSize: "0.85rem", fontWeight: 600 }}>{d.name}</div>
                            <div style={{ fontSize: "0.7rem", color: "#64748b", marginTop: 2 }}>{d.threshold}</div>
                          </div>
                          <SeverityBadge severity={d.severity} />
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="premium-glass" style={{ padding: "1.5rem", borderRadius: 16 }}>
                    <div className="panel-header">
                      <h3><Shield size={18} /> Signature Rules ({(rules.payload_rules?.length || 0) + (rules.port_rules?.length || 0)})</h3>
                    </div>
                    <div className="db-table-wrap" style={{ marginTop: 12 }}>
                      <table className="db-table">
                        <thead><tr><th>Name</th><th>Category</th><th>Severity</th><th>CVE</th></tr></thead>
                        <tbody>
                          {rules.payload_rules?.map(r => (
                            <tr key={r.name}>
                              <td style={{ fontSize: "0.82rem" }}>{r.name}</td>
                              <td style={{ fontSize: "0.75rem", color: "#94a3b8" }}>{r.category}</td>
                              <td><SeverityBadge severity={r.severity} /></td>
                              <td><code style={{ fontSize: "0.72rem", color: "#64748b" }}>{r.cve || "—"}</code></td>
                            </tr>
                          ))}
                          {rules.port_rules?.map(r => (
                            <tr key={r.name + r.port}>
                              <td style={{ fontSize: "0.82rem" }}>{r.name} <code style={{ color: "#64748b", fontSize: "0.7rem" }}>:{r.port}</code></td>
                              <td style={{ fontSize: "0.75rem", color: "#94a3b8" }}>Port Rule</td>
                              <td><SeverityBadge severity={r.severity} /></td>
                              <td><code style={{ fontSize: "0.72rem", color: "#64748b" }}>—</code></td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </>
              )}
            </div>
          )}

          {/* ── PCAP Analysis ── */}
          {activeTab === "pcap" && (
            <div className="fade-in">
              <div className="premium-glass" style={{ padding: "1.5rem", borderRadius: 16, marginBottom: "1.5rem" }}>
                <div className="panel-header">
                  <h3><FileText size={18} style={{ color: "#3b82f6" }} /> Offline PCAP Forensic File Analysis</h3>
                  <span style={{ fontSize: "0.75rem", color: "#64748b" }}>Upload .pcap / .pcapng trace file for offline inspection</span>
                </div>

                <form onSubmit={handlePcapUpload} style={{ marginTop: "1rem", display: "flex", gap: 12, alignItems: "center" }}>
                  <input
                    type="file"
                    accept=".pcap,.pcapng"
                    onChange={e => setPcapFile(e.target.files[0])}
                    className="form-input"
                    style={{ flex: 1, padding: "8px 12px" }}
                  />
                  <button type="submit" className="login-btn" disabled={pcapLoading || !pcapFile} style={{ width: "auto", padding: "10px 20px" }}>
                    {pcapLoading ? <RefreshCw size={16} className="spin" /> : <Upload size={16} />}
                    {pcapLoading ? "Analyzing Packet Trace..." : "Analyze PCAP File"}
                  </button>
                </form>
                {pcapError && <div className="login-error" style={{ marginTop: 12 }}>{pcapError}</div>}
              </div>

              {pcapReport && (
                <div className="fade-in flex-col gap-6" style={{ display: "flex", flexDirection: "column", gap: "1.5rem" }}>
                  {/* Summary Cards */}
                  <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: "1rem" }}>
                    <div className="kpi-card premium-glass">
                      <div className="kpi-icon blue"><FileText size={24} /></div>
                      <div className="kpi-data"><p className="kpi-label">Analyzed File</p><h3 className="kpi-val" style={{ fontSize: "0.95rem" }}>{pcapReport.filename}</h3></div>
                    </div>
                    <div className="kpi-card premium-glass">
                      <div className="kpi-icon purple"><Activity size={24} /></div>
                      <div className="kpi-data"><p className="kpi-label">Total Packets</p><h3 className="kpi-val">{pcapReport.total_packets}</h3></div>
                    </div>
                    <div className="kpi-card premium-glass">
                      <div className="kpi-icon red"><AlertTriangle size={24} /></div>
                      <div className="kpi-data"><p className="kpi-label">Threats Detected</p><h3 className="kpi-val" style={{ color: pcapReport.threat_count > 0 ? "#f87171" : "#10b981" }}>{pcapReport.threat_count}</h3></div>
                    </div>
                    <div className="kpi-card premium-glass">
                      <div className="kpi-icon green"><CheckCircle size={24} /></div>
                      <div className="kpi-data"><p className="kpi-label">Clean Ratio</p><h3 className="kpi-val">{pcapReport.total_packets > 0 ? `${(((pcapReport.total_packets - pcapReport.threat_count) / pcapReport.total_packets) * 100).toFixed(1)}%` : "100%"}</h3></div>
                    </div>
                  </div>

                  {/* Top Threat Findings Table */}
                  <div className="premium-glass" style={{ padding: "1.5rem", borderRadius: 16 }}>
                    <div className="panel-header">
                      <h3><Shield size={18} /> Identified Threats in PCAP</h3>
                      <span className="badge-count">{pcapReport.threats.length} Threats</span>
                    </div>
                    <div className="db-table-wrap" style={{ marginTop: 12 }}>
                      <table className="db-table">
                        <thead><tr><th>Packet #</th><th>Type</th><th>Category</th><th>Description</th><th>Source &rarr; Destination</th><th>Action</th></tr></thead>
                        <tbody>
                          {pcapReport.threats.map((t, idx) => (
                            <tr key={idx}>
                              <td><code>#{t.packet_no}</code></td>
                              <td><TypeBadge type={t.type} /></td>
                              <td style={{ fontSize: "0.78rem" }}>{t.category}</td>
                              <td style={{ fontSize: "0.8rem", color: "#e2e8f0" }}>{t.description}</td>
                              <td><code>{t.src_ip} &rarr; {t.dst_ip}</code></td>
                              <td><button onClick={() => blockIp(t.src_ip)} className="block-btn-sm">Block IP</button></td>
                            </tr>
                          ))}
                          {pcapReport.threats.length === 0 && (
                            <tr><td colSpan={6} style={{ textAlign: "center", color: "#10b981", padding: "1.5rem" }}>✓ No threats or malicious traffic identified in this packet trace file!</td></tr>
                          )}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* ── IP Whitelist ── */}
          {activeTab === "whitelist" && (
            <div className="fade-in">
              <div className="premium-glass" style={{ padding: "1.5rem", borderRadius: 16, marginBottom: "1.5rem" }}>
                <div className="panel-header">
                  <h3><ShieldCheck size={18} style={{ color: "#10b981" }} /> Trusted IP / CIDR Whitelist Manager</h3>
                  <span style={{ fontSize: "0.75rem", color: "#64748b" }}>Whitelisted hosts bypass threat scanning & false positive alerts</span>
                </div>

                <form onSubmit={handleAddWhitelist} style={{ marginTop: "1rem", display: "flex", gap: 12, alignItems: "center" }}>
                  <input
                    type="text"
                    placeholder="IP or CIDR (e.g. 192.168.1.50 or 10.0.0.0/24)"
                    value={newWhIp}
                    onChange={e => setNewWhIp(e.target.value)}
                    className="form-input"
                    style={{ flex: 1 }}
                    required
                  />
                  <input
                    type="text"
                    placeholder="Reason (e.g. Corporate Gateway / Video Server)"
                    value={newWhReason}
                    onChange={e => setNewWhReason(e.target.value)}
                    className="form-input"
                    style={{ flex: 1 }}
                  />
                  <button type="submit" className="login-btn" style={{ width: "auto", padding: "10px 20px" }}>
                    <Plus size={16} /> Add Whitelist
                  </button>
                </form>
              </div>

              <div className="premium-glass" style={{ padding: "1.5rem", borderRadius: 16 }}>
                <div className="panel-header">
                  <h3><ShieldCheck size={18} /> Active Whitelisted Registry</h3>
                  <span className="badge-count">{whitelist.length} Entries</span>
                </div>
                <div className="db-table-wrap" style={{ marginTop: 12 }}>
                  <table className="db-table">
                    <thead><tr><th>IP / CIDR</th><th>Reason</th><th>Added By</th><th>Created At</th><th>Action</th></tr></thead>
                    <tbody>
                      {whitelist.map(w => (
                        <tr key={w.id}>
                          <td><code style={{ color: "#10b981", fontWeight: 700 }}>{w.ip_or_cidr}</code></td>
                          <td style={{ fontSize: "0.8rem", color: "#94a3b8" }}>{w.reason || "—"}</td>
                          <td style={{ fontSize: "0.75rem", color: "#64748b" }}>{w.added_by}</td>
                          <td style={{ fontSize: "0.75rem", color: "#64748b" }}>{w.created_at}</td>
                          <td>
                            <button onClick={() => handleRemoveWhitelist(w.id)} className="logout-btn" style={{ padding: "4px 10px", fontSize: "0.72rem" }}>
                              <Trash2 size={12} /> Remove
                            </button>
                          </td>
                        </tr>
                      ))}
                      {whitelist.length === 0 && (
                        <tr><td colSpan={5} style={{ textAlign: "center", color: "#64748b", padding: "1.5rem" }}>No whitelisted IPs registered yet.</td></tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* ── AI Tuning ── */}
          {activeTab === "ml_tuning" && (
            <div className="fade-in flex-col gap-6">
              <div className="premium-glass" style={{ padding: "1.5rem", borderRadius: 16 }}>
                <div className="panel-header">
                  <h3><Sliders size={18} style={{ color: "#8b5cf6" }} /> AI Model Selection & Sensitivity Tuning</h3>
                  <span style={{ fontSize: "0.75rem", color: "#64748b" }}>Dynamically change anomaly ML algorithm and contamination threshold</span>
                </div>

                <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "1.5rem", marginTop: "1.5rem" }}>
                  <div>
                    <label style={{ fontSize: "0.85rem", color: "#94a3b8", fontWeight: 600 }}>Active Machine Learning Algorithm</label>
                    <div style={{ display: "flex", flexDirection: "column", gap: 10, marginTop: 10 }}>
                      {[
                        { id: "isolation_forest", name: "Isolation Forest", desc: "Tree-based outlier isolation — best overall for zero-day network bursts" },
                        { id: "one_class_svm", name: "One-Class SVM", desc: "Support Vector boundary fitting for complex high-dimensional non-linear patterns" },
                        { id: "local_outlier_factor", name: "Local Outlier Factor (LOF)", desc: "Density-based anomaly detection comparing local density against neighbors" }
                      ].map(m => (
                        <div
                          key={m.id}
                          onClick={() => handleUpdateMlConfig(m.id, mlConfig.contamination)}
                          style={{
                            padding: "12px 14px", borderRadius: 10, cursor: "pointer",
                            background: mlConfig.model_type === m.id ? "rgba(139,92,246,0.15)" : "rgba(255,255,255,0.03)",
                            border: `1px solid ${mlConfig.model_type === m.id ? "#8b5cf6" : "rgba(255,255,255,0.08)"}`
                          }}
                        >
                          <div style={{ fontWeight: 700, fontSize: "0.9rem", color: mlConfig.model_type === m.id ? "#a78bfa" : "#e2e8f0" }}>{m.name}</div>
                          <div style={{ fontSize: "0.75rem", color: "#64748b", marginTop: 4 }}>{m.desc}</div>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div>
                    <label style={{ fontSize: "0.85rem", color: "#94a3b8", fontWeight: 600 }}>
                      Contamination Sensitivity: <span style={{ color: "#a78bfa", fontWeight: 800 }}>{(mlConfig.contamination * 100).toFixed(1)}%</span>
                    </label>
                    <p style={{ fontSize: "0.75rem", color: "#64748b", margin: "6px 0 16px" }}>
                      Lower contamination reduces false positives; higher contamination increases sensitivity to rare anomalies.
                    </p>
                    <input
                      type="range"
                      min="0.001"
                      max="0.05"
                      step="0.001"
                      value={mlConfig.contamination}
                      onChange={e => handleUpdateMlConfig(mlConfig.model_type, e.target.value)}
                      style={{ width: "100%", accentColor: "#8b5cf6" }}
                    />
                    <div style={{ display: "flex", justifyContent: "space-between", fontSize: "0.7rem", color: "#64748b", marginTop: 4 }}>
                      <span>0.1% (Strict)</span><span>1.0% (Default)</span><span>5.0% (Sensitive)</span>
                    </div>

                    <div style={{ marginTop: "2rem", padding: "14px", borderRadius: 10, background: "rgba(255,255,255,0.03)", border: "1px solid rgba(255,255,255,0.08)" }}>
                      <div style={{ fontSize: "0.8rem", color: "#94a3b8" }}>Training Status</div>
                      <div style={{ fontWeight: 700, color: mlConfig.is_trained ? "#10b981" : "#f59e0b", marginTop: 4, display: "flex", alignItems: "center", gap: 6 }}>
                        {mlUpdating ? <RefreshCw size={14} className="spin" /> : <CheckCircle size={14} />}
                        {mlUpdating ? "Retraining ML Model..." : mlConfig.is_trained ? "Model Fitted & Active on KDD Dataset" : "Initializing..."}
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* ── Custom Rules ── */}
          {activeTab === "custom_rules" && (
            <div className="fade-in">
              <div className="premium-glass" style={{ padding: "1.5rem", borderRadius: 16, marginBottom: "1.5rem" }}>
                <div className="panel-header">
                  <h3><FileCode size={18} style={{ color: "#3b82f6" }} /> Dynamic Custom Signature Rules Manager</h3>
                  <span style={{ fontSize: "0.75rem", color: "#64748b" }}>Create custom regex, port, and IP signature rules dynamically</span>
                </div>

                <form onSubmit={handleAddCustomRule} style={{ marginTop: "1rem", display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 12 }}>
                  <input type="text" placeholder="Rule Name (e.g. Custom Malware Flag)" value={newRName} onChange={e => setNewRName(e.target.value)} className="form-input" required />
                  <select value={newRType} onChange={e => setNewRType(e.target.value)} className="form-input">
                    <option value="payload">Payload Regex Pattern</option>
                    <option value="port">Suspicious Port Number</option>
                    <option value="ip">Blacklisted IP Address</option>
                  </select>
                  <input type="text" placeholder="Pattern / Port / IP (e.g. eval\(base64)" value={newRVal} onChange={e => setNewRVal(e.target.value)} className="form-input" required />
                  <input type="text" placeholder="Category (e.g. Web Exploit)" value={newRCat} onChange={e => setNewRCat(e.target.value)} className="form-input" />
                  <select value={newRSev} onChange={e => setNewRSev(e.target.value)} className="form-input">
                    <option value="LOW">LOW</option><option value="MEDIUM">MEDIUM</option><option value="HIGH">HIGH</option><option value="CRITICAL">CRITICAL</option>
                  </select>
                  <button type="submit" className="login-btn" style={{ width: "auto" }}>
                    <Plus size={16} /> Create Dynamic Rule
                  </button>
                </form>
              </div>

              <div className="premium-glass" style={{ padding: "1.5rem", borderRadius: 16 }}>
                <div className="panel-header">
                  <h3><FileCode size={18} /> Active Dynamic Rules</h3>
                  <span className="badge-count">{customRules.length} Custom Rules</span>
                </div>
                <div className="db-table-wrap" style={{ marginTop: 12 }}>
                  <table className="db-table">
                    <thead><tr><th>Status</th><th>Type</th><th>Name</th><th>Pattern / Value</th><th>Category</th><th>Severity</th><th>Action</th></tr></thead>
                    <tbody>
                      {customRules.map(r => (
                        <tr key={r.id}>
                          <td>
                            <button onClick={() => handleToggleCustomRule(r.id, r.enabled)} className="icon-btn" style={{ color: r.enabled ? "#10b981" : "#64748b" }}>
                              {r.enabled ? <ToggleRight size={22} /> : <ToggleLeft size={22} />}
                            </button>
                          </td>
                          <td><span className="badge" style={{ background: "rgba(59,130,246,0.15)", color: "#60a5fa", border: "1px solid #2563eb", padding: "2px 6px", borderRadius: 4, fontSize: "0.68rem" }}>{r.rule_type}</span></td>
                          <td style={{ fontWeight: 700 }}>{r.name}</td>
                          <td><code>{r.pattern_or_port}</code></td>
                          <td style={{ fontSize: "0.8rem", color: "#94a3b8" }}>{r.category}</td>
                          <td><SeverityBadge severity={r.severity} /></td>
                          <td>
                            <button onClick={() => handleDeleteCustomRule(r.id)} className="logout-btn" style={{ padding: "4px 8px", fontSize: "0.72rem" }}>
                              <Trash2 size={12} />
                            </button>
                          </td>
                        </tr>
                      ))}
                      {customRules.length === 0 && (
                        <tr><td colSpan={7} style={{ textAlign: "center", color: "#64748b", padding: "1.5rem" }}>No dynamic custom rules created yet. Built-in signatures active.</td></tr>
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* ── Intel Sync ── */}
          {activeTab === "intel_sync" && (
            <div className="fade-in">
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "1.5rem" }}>
                <div className="premium-glass" style={{ padding: "1.5rem", borderRadius: 16 }}>
                  <div className="panel-header">
                    <h3><Download size={18} style={{ color: "#3b82f6" }} /> Export STIX 2.1 Threat Bundle</h3>
                  </div>
                  <p style={{ fontSize: "0.8rem", color: "#94a3b8", margin: "10px 0 16px" }}>
                    Export active blocked IP indicators and threat patterns in standard STIX 2.1 JSON format for sharing with other corporate security nodes or SIEMs.
                  </p>
                  <button onClick={handleExportThreatIntel} className="login-btn" style={{ width: "auto" }}>
                    <Share2 size={16} /> Export STIX Threat Bundle
                  </button>
                </div>

                <div className="premium-glass" style={{ padding: "1.5rem", borderRadius: 16 }}>
                  <div className="panel-header">
                    <h3><Upload size={18} style={{ color: "#10b981" }} /> Import External Threat Feed</h3>
                  </div>
                  <textarea
                    placeholder='Paste STIX 2.1 JSON or IP list e.g. [{"ip": "1.2.3.4", "reason": "C2 Domain"}]'
                    value={importJson}
                    onChange={e => setImportJson(e.target.value)}
                    className="form-input"
                    style={{ width: "100%", height: 110, fontSize: "0.75rem", fontFamily: "monospace" }}
                  />
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: 12 }}>
                    <button onClick={handleImportThreatIntel} className="login-btn" style={{ width: "auto" }}>
                      <Upload size={16} /> Import Threat Feed
                    </button>
                    {syncMsg && <span style={{ fontSize: "0.8rem", color: "#10b981" }}>{syncMsg}</span>}
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* ── Users & Roles (RBAC) ── */}
          {activeTab === "users" && role === "Admin" && (
            <div className="fade-in">
              <div className="premium-glass" style={{ padding: "1.5rem", borderRadius: 16, marginBottom: "1.5rem" }}>
                <div className="panel-header">
                  <h3><Users size={18} style={{ color: "#ec4899" }} /> Provision Customer Account &amp; Assign Role</h3>
                  <span style={{ fontSize: "0.75rem", color: "#64748b" }}>Create tenant customer accounts with Role-Based Access Control</span>
                </div>

                <form onSubmit={handleCreateUser} style={{ marginTop: "1rem", display: "grid", gridTemplateColumns: "1fr 1fr 1fr 1fr auto", gap: 12 }}>
                  <input type="text" placeholder="Username" value={newUName} onChange={e => setNewUName(e.target.value)} className="form-input" required />
                  <input type="password" placeholder="Password" value={newUPass} onChange={e => setNewUPass(e.target.value)} className="form-input" required />
                  <select value={newURole} onChange={e => setNewURole(e.target.value)} className="form-input">
                    <option value="Admin">Admin (Full Access)</option>
                    <option value="Analyst">Analyst (SOC Ops &amp; Blocking)</option>
                    <option value="Viewer">Viewer (Read-Only Customer)</option>
                  </select>
                  <input type="email" placeholder="Customer Email" value={newUEmail} onChange={e => setNewUEmail(e.target.value)} className="form-input" />
                  <button type="submit" className="login-btn" style={{ width: "auto" }}>
                    <Plus size={16} /> Create Account
                  </button>
                </form>
              </div>

              <div className="premium-glass" style={{ padding: "1.5rem", borderRadius: 16 }}>
                <div className="panel-header">
                  <h3><Users size={18} /> Customer User Accounts Registry</h3>
                  <span className="badge-count">{usersList.length} Registered Users</span>
                </div>
                <div className="db-table-wrap" style={{ marginTop: 12 }}>
                  <table className="db-table">
                    <thead><tr><th>ID</th><th>Username</th><th>Role</th><th>Email</th><th>Created At</th><th>Last Login</th><th>Action</th></tr></thead>
                    <tbody>
                      {usersList.map(u => (
                        <tr key={u.id}>
                          <td><code>#{u.id}</code></td>
                          <td style={{ fontWeight: 700, color: "#f8fafc" }}>{u.username}</td>
                          <td>
                            <span style={{
                              fontSize: "0.7rem", fontWeight: 700, padding: "2px 8px", borderRadius: "1rem",
                              background: u.role === "Admin" ? "rgba(236,72,153,0.15)" : u.role === "Analyst" ? "rgba(59,130,246,0.15)" : "rgba(16,185,129,0.15)",
                              color: u.role === "Admin" ? "#ec4899" : u.role === "Analyst" ? "#3b82f6" : "#10b981",
                              border: `1px solid ${u.role === "Admin" ? "#ec4899" : u.role === "Analyst" ? "#3b82f6" : "#10b981"}`
                            }}>
                              {u.role}
                            </span>
                          </td>
                          <td style={{ fontSize: "0.8rem", color: "#94a3b8" }}>{u.email || "N/A"}</td>
                          <td style={{ fontSize: "0.8rem", color: "#64748b" }}>{u.created_at}</td>
                          <td style={{ fontSize: "0.8rem", color: u.last_login ? "#10b981" : "#64748b" }}>{u.last_login || "Never"}</td>
                          <td>
                            {u.username !== username && (
                              <button onClick={() => handleDeleteUser(u.id)} className="logout-btn" style={{ padding: "4px 8px", fontSize: "0.72rem" }}>
                                <Trash2 size={12} /> Remove
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}


          {/* ── Logs & Traffic ── */}
          {activeTab === "logs" && (
            <div className="fade-in logs-main premium-glass">
              <div className="panel-header">
                <h3><Terminal size={18} /> System &amp; Traffic Logs</h3>
                <button className="export-btn" onClick={exportLogs}>Download Logs</button>
              </div>
              <div className="logs-grid flex gap-[1.5rem] h-full overflow-hidden items-stretch">
                <div className="terminal-window">
                  <div className="term-head">Engine Diagnostic Alerts</div>
                  <div className="term-feed">
                    {logs.length === 0 && <div className="term-line" style={{ opacity: 0.4 }}>Awaiting daemon logs...</div>}
                    {logs.map((log, idx) => {
                      const cls = log.message.includes("CRITICAL") || log.message.includes("Threat") ? "term-danger"
                        : log.message.includes("error") ? "term-warn"
                        : log.message.includes("Active") || log.message.includes("Blocked") ? "term-success"
                        : "term-normal";
                      return (
                        <div key={idx} className={`term-line ${cls}`}>
                          <span className="term-time">[{log.timestamp}]</span>
                          <span className="term-msg">{log.message}</span>
                        </div>
                      );
                    })}
                    <div ref={logsEndRef} />
                  </div>
                </div>
                <div className="terminal-window">
                  <div className="term-head">
                    <span>Live Raw Packet Stream</span>
                    <span className="text-primary pulse">● LIVE</span>
                  </div>
                  <div className="term-feed">
                    {livePackets.length === 0 && <div className="term-line" style={{ opacity: 0.4 }}>Tapping interface...</div>}
                    {livePackets.map((pkt, idx) => (
                      <div key={idx} className="term-line">
                        <span className="term-time">[{pkt.timestamp}]</span>
                        <span className={`pkt-proto ${pkt.proto === "TCP" ? "pkt-tcp" : pkt.proto === "UDP" ? "pkt-udp" : "pkt-other"}`}>{pkt.proto}</span>
                        <span className="pkt-ips">{pkt.src}:{pkt.src_port || "*"} &rarr; {pkt.dst}:{pkt.dst_port || "*"}</span>
                        <span className="pkt-len">[{pkt.size}B]</span>
                      </div>
                    ))}
                    <div ref={trafficEndRef} />
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* ── API Explorer ── */}
          {activeTab === "api" && (
            <div className="fade-in">
              <div className="premium-glass" style={{ padding: "1.5rem", borderRadius: 16 }}>
                <div className="panel-header">
                  <h3><Code2 size={18} /> REST API Reference</h3>
                  <span style={{ fontSize: "0.75rem", color: "#64748b" }}>Base: http://localhost:5000</span>
                </div>
                {[
                  { method: "POST",   path: "/api/login",          auth: false, desc: "Authenticate and get JWT token" },
                  { method: "GET",    path: "/api/health",          auth: false, desc: "Health check (unauthenticated)" },
                  { method: "GET",    path: "/api/alerts",          auth: true,  desc: "Paginated alert history (?page&severity&type)" },
                  { method: "GET",    path: "/api/alerts/export",   auth: true,  desc: "Export alerts as CSV or JSON (?format=csv|json)" },
                  { method: "GET",    path: "/api/stats",           auth: true,  desc: "Alert statistics and severity breakdown" },
                  { method: "GET",    path: "/api/blocked-ips",     auth: true,  desc: "List all blocked IPs with audit trail" },
                  { method: "POST",   path: "/api/block-ip",        auth: true,  desc: "Block an IP address (body: {ip, reason, severity})" },
                  { method: "DELETE", path: "/api/block-ip/<ip>",   auth: true,  desc: "Unblock an IP address" },
                  { method: "GET",    path: "/api/rules",           auth: true,  desc: "List all active detection rules + anomaly detectors" },
                  { method: "GET",    path: "/api/events",          auth: true,  desc: "System event log (?limit=200)" },
                ].map(({ method, path, auth, desc }) => {
                  const methodColor = { GET: "#3b82f6", POST: "#10b981", DELETE: "#ef4444" }[method] || "#94a3b8";
                  const curl = auth
                    ? `curl -H "Authorization: Bearer <TOKEN>" ${API_BASE}${path}`
                    : `curl ${API_BASE}${path}`;
                  return (
                    <div key={path} style={{
                      display: "flex", alignItems: "flex-start", gap: 12, marginTop: 12,
                      padding: "12px 14px", borderRadius: 10,
                      background: "rgba(255,255,255,0.03)", border: "1px solid rgba(255,255,255,0.07)"
                    }}>
                      <span style={{
                        background: `${methodColor}22`, color: methodColor, border: `1px solid ${methodColor}44`,
                        borderRadius: 6, padding: "3px 10px", fontSize: "0.72rem",
                        fontWeight: 700, minWidth: 60, textAlign: "center"
                      }}>{method}</span>
                      <div style={{ flex: 1 }}>
                        <code style={{ fontSize: "0.85rem", color: "#e2e8f0" }}>{path}</code>
                        <p style={{ fontSize: "0.75rem", color: "#64748b", margin: "4px 0 6px" }}>{desc}</p>
                        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                          <code style={{ fontSize: "0.68rem", color: "#475569", flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{curl}</code>
                          <button onClick={() => navigator.clipboard.writeText(curl)} className="icon-btn" style={{ flexShrink: 0, fontSize: "0.68rem" }}>Copy</button>
                        </div>
                      </div>
                      {!auth && <span style={{ fontSize: "0.7rem", color: "#10b981", border: "1px solid #10b98133", padding: "2px 8px", borderRadius: 6 }}>Public</span>}
                    </div>
                  );
                })}
              </div>
            </div>
          )}

        </div>
      </main>
    </div>
  );
}

export default App;
