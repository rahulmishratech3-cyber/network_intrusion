# 🛡️ NIDS-Nexus: Intelligent Threat Defense Engine

![Python](https://img.shields.io/badge/Python-3.10+-blue?style=for-the-badge&logo=python)
![React](https://img.shields.io/badge/React-18+-cyan?style=for-the-badge&logo=react)
![Flask](https://img.shields.io/badge/Flask-SocketIO-black?style=for-the-badge&logo=flask)
![scikit-learn](https://img.shields.io/badge/Scikit--Learn-Machine%20Learning-orange?style=for-the-badge&logo=scikit-learn)

**NIDS-Nexus** is a cross-platform, real-time Network Intrusion Detection & Prevention System. It actively and physically sniffs packets across your system networks and leverages both **Signature-based logic** and advanced **Machine Learning Neural Data Models** (trained iteratively against the US Defense **KDD Cup 99** dataset) to instantly flag anomalies. 

It boasts a gorgeous, highly optimized, neo-cyberpunk **React Web UI** that streams physical traffic logs natively in milliseconds using WebSockets and actively injects real system Firewalls to drop attacker traffic via OS-level bridging.

---

## ⚡ Core Features

- 📡 **Deep Packet Sniffing:** Powered by Scapy directly capturing live streams natively from Wi-Fi/Ethernet interfaces.
- 🧠 **AI Anomaly Engine:** Auto-fetches and trains on KDD Cup 99 (100k+ profiles) using an `IsolationForest` model to detect never-before-seen zero-day packet sizes & flooding time delays.
- ⚔️ **Signature Threat Feeds:** Rule-based detection against known trojan ports (4444, 31337) and active payload hijacking attempts (`etc/passwd`, SQLis).
- ⛓️ **IPS Auto-Blocking Firewalls:** Transform NIDS into pure IPS. The frontend **[BLOCK]** buttons actively inject immediate network drops utilizing dynamic OS detection:
  - Linux: `iptables`
  - Windows: `netsh`
  - macOS: `pfctl`
- 🖥️ **Ultra-Fast React Dashboard:** Glassmorphic UI featuring live payload traffic stream logs, analytical ratios, and real-time Socket.IO feeds.

---

## ⚙️ Prerequisites

- **Python 3.10+**
- **Node.js (NPM) LTS**
- **Npcap** *(Strictly required only for Windows users to allow Python to capture raw network traces)*

---

## 🚀 One-Click Quick Start 

The environment requires ZERO manual package setups. We've built highly tailored OS-specific installers that establish native virtual environments, boot the dependencies, and synchronize concurrent web interfaces for you out-of-the-box!

### 🍎 Linux / macOS
Grant the root execution shell script standard access:
```bash
chmod +x start_nids.sh
sudo ./start_nids.sh
```
*(Note: Initial booting requires Python to download the 18MB KDD Machine Learning dataset internally. Wait approximately ~30 seconds for the engine to optimize).*

### 🪟 Windows Setup
1. Right-Click **`start_nids.bat`** 
2. Select **"Run as Administrator"**
*(The batch file features an interactive console UI capable of officially routing any missing dependencies (like Node/Python/Npcap) ensuring perfect deployments without confusing setups.)*

---

## 📊 Usage Guide

1. Navigate to **http://localhost:5173** automatically upon launcher initialization.
2. Select the **Logs & Traffic** tab to witness true live streaming matrix-style packets over your network interface.
3. Test the NIDS loopback by hitting your local machine with a sample payload intrusion:
```bash
curl "http://127.0.0.1:5000/?q=union+select"
```
4. Find the Threat in the **Recent Intrusions** tab, review its source size and IP format, and click **BLOCK** to drop future attacks instantly at the Kernel firewall.

## ⚖️ Legal Disclaimer
This project is strictly developed for educational analysis, defense testing, and academic machine learning. Unauthorized interception of networks that do not belong to you is illegal. The developers hold no liability for misuse.
