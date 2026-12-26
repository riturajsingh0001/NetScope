# 🔬 NetScope — Network Traffic Analyzer

<div align="center">

![NetScope](https://img.shields.io/badge/NetScope-v1.0-00f0ff?style=for-the-badge&logo=wireshark&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-a78bfa?style=for-the-badge)
![JavaScript](https://img.shields.io/badge/JavaScript-ES6+-f7df1e?style=for-the-badge&logo=javascript&logoColor=black)
![HTML5](https://img.shields.io/badge/HTML5-Canvas-e34f26?style=for-the-badge&logo=html5&logoColor=white)

**A powerful, client-side network traffic analyzer with a stunning cybersecurity-themed UI.**

Analyze `.pcap` and `.pcapng` files directly in your browser — no server, no uploads, complete privacy.

</div>

---

## ✨ Features

### 📊 Dashboard
- Real-time packet statistics (total packets, protocols, alerts, duration, bytes, rate)
- Protocol distribution donut chart with animations
- Traffic timeline visualization
- Top talkers analysis
- Port activity breakdown
- Alert severity summary

### 📦 Packet Inspector
- Wireshark-style packet table with sorting & filtering
- Detailed protocol layer dissection (Ethernet → IPv4 → TCP/UDP → Application)
- TCP flags displayed as `[SYN, ACK]` — not raw objects
- HTTP headers expanded into readable key-value pairs
- Integrated hex/ASCII payload inspector with search & color-coded protocol layers

### 🔒 Threat Detection
- **Port Scanning** — detects single IPs hitting 10+ ports
- **SYN Flood** — flags 50+ unanswered SYN packets
- **DNS Tunneling** — catches unusually long/high-entropy DNS queries
- **Suspicious Ports** — alerts on known malicious ports (4444, 31337, etc.)
- **ARP Spoofing** — detects IP-to-MAC mapping conflicts
- **Brute Force** — flags 20+ connections to SSH/RDP/FTP/Telnet
- **Data Exfiltration** — monitors for 10MB+ outbound transfers
- **ICMP Tunneling** — detects oversized ICMP payloads
- **Cleartext Credentials** — catches HTTP Basic Auth, FTP USER/PASS

### 📈 Charts & Visualizations
- Animated protocol donut chart
- Traffic timeline with gradient fills
- Top talkers horizontal bar chart
- Port activity vertical bar chart
- Packet size histogram
- All charts render on HTML5 Canvas at 60fps

### 🔗 Connections View
- Aggregated connection table showing src ↔ dst pairs
- Protocol, packet count, and byte count per connection

### 🌍 Interactive 3D Globe (GeoIP Map)
- **Rotating 3D Earth** with simplified continent outlines
- **Drag to rotate** (mouse + touchpad + touch)
- **Scroll/pinch to zoom** — trackpad two-finger scroll rotates the globe
- **Inertia physics** — flick and the globe keeps spinning with friction decay
- **Pulsing IP dots** — cyan (source), magenta (destination)
- **Connection arcs** — curved lines between communicating IPs
- **Hover tooltips** — IP address, country, packet count
- **Realistic earth feel** — ocean gradient, specular highlight, shadow terminator, multi-layered atmosphere glow
- Approximate geolocation via first-octet IP range mapping

### 🕸️ Network Graph
- Force-directed graph of IP communication patterns
- Node size proportional to traffic volume
- Color-coded by role (source/destination/balanced)
- Interactive drag, zoom, and hover tooltips

### 🔄 TCP Stream Reconstruction
- Reassembles TCP conversations from raw packet data
- Chat-style conversation view (client ↔ server bubbles)
- TCP flag indicators (`── → [SYN] ──`, `── ← [SYN,ACK] ──`)
- Raw text and hex dump views
- Copy stream content to clipboard

### 📄 Export & Reports
- **PDF Report** — professional security assessment with executive summary, threat analysis, protocol breakdown, top talkers
- **JSON Export** — full decoded packet data
- **CSV Export** — tabular packet data
- **Original File** — re-download the uploaded capture

### 📁 Session History
- Tracks multiple file analyses within the same browser session
- Switch between previously analyzed captures instantly
- History clears when the tab is closed (privacy-first)

### ⌨️ Keyboard Shortcuts

| Key | Action |
|---|---|
| `1` – `6` | Switch tabs (Dashboard, Packets, Alerts, Charts, Connections, Export) |
| `Ctrl+O` | Open file |
| `Esc` | Back to upload screen |

---

## 🚀 Getting Started

### Prerequisites
- A modern web browser (Chrome, Firefox, Edge, Safari)
- [Node.js](https://nodejs.org/) (only needed for the local dev server)

### Run Locally

```bash
# Clone the repository
git clone https://github.com/riturajsingh0001/NetScope.git
cd NetScope

# Start a local server (Node.js or Python)
npx serve -p 3000
# or: python -m http.server 3000

# Open in browser
# http://localhost:3000
```

Alternatively, you can use any static file server — or simply open `index.html` in your browser (some features like file drag-and-drop work best with a proper server).

### Sample Captures
Ready-to-use `.pcap` / `.pcapng` captures are included in `test files/` (such as `sample_suspicious_traffic.pcap`, `malware_exec.pcap`, and `ETH_IPv4_TCP_syn.pcap`), or you can generate a fresh suspicious capture with:

```bash
python generate_sample.py
```

### No Installation Required
This is a **100% client-side application**. Your files never leave your browser. There is no backend, no API calls, no data collection.

---

## 📂 Project Structure

```
NetScope/
├── index.html                  # Main HTML file
├── styles.css                  # Cybersecurity-themed CSS
├── generate_sample.py          # Script to generate sample suspicious PCAPs
├── test files/                 # Sample .pcap / .pcapng captures for testing
└── js/
    ├── app.js                  # Main application logic & UI
    ├── pcap-parser.js          # PCAP binary format parser
    ├── pcapng-parser.js        # PCAPNG binary format parser
    ├── protocol-decoder.js     # Multi-layer protocol decoder
    ├── threat-detector.js      # Security threat detection engine
    ├── visualizations.js       # Chart rendering (Canvas 2D)
    ├── network-graph.js        # Force-directed network graph
    ├── geo-map.js              # Interactive 3D globe visualization
    ├── stream-viewer.js        # TCP stream reconstruction
    ├── report-generator.js     # PDF report generation
    ├── payload-inspector.js    # Hex/ASCII payload viewer
    └── capture-history.js      # Session-based capture history
```

---

## 🛠️ Technology Stack

- **HTML5** — semantic structure
- **CSS3** — glassmorphism, animations, dark cybersecurity theme
- **JavaScript (ES6+)** — zero dependencies, no frameworks
- **HTML5 Canvas** — all charts, graphs, and the 3D globe
- **Web APIs** — FileReader, Blob, ArrayBuffer, DataView, Uint8Array

### Zero Dependencies
No npm packages. No build step. No bundler. Just clean, hand-crafted JavaScript.

---

## 🎨 Design

- **Dark cybersecurity theme** with navy/charcoal backgrounds
- **Glassmorphism cards** with animated gradient borders
- **Neon accents** — cyan `#00f0ff`, magenta `#ff006e`, violet `#a78bfa`
- **Animated scan line** and particle effects
- **HiDPI/Retina** support on all canvas visualizations
- **Responsive layout** with collapsible sidebar

---

## 📝 Supported Protocols

| Layer | Protocols |
|---|---|
| Data Link | Ethernet II, Linux Cooked Capture (SLL), BSD Loopback, Raw IP |
| Network | IPv4, ARP |
| Transport | TCP, UDP, ICMP |
| Application | HTTP, DNS |

---

## 📸 Screenshots

Upload your `.pcap` file and explore:
- 📊 Interactive dashboard with real-time stats
- 🔍 Deep packet inspection with protocol dissection
- 🛡️ Automated threat detection with severity ratings
- 🌍 3D globe showing geographic IP distribution
- 📄 Professional PDF security reports

---

## 📄 License

This project is licensed under the MIT License.

---

## 👤 Author

**Rituraj Singh**

---

<div align="center">

Made with ❤️ by **Rituraj Singh**

</div>
