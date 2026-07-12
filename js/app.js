/**
 * NetScope — Main Application Controller
 * Orchestrates PCAP/PCAPNG parsing, protocol decoding, threat detection,
 * visualization rendering, and UI management.
 */
(function () {
  'use strict';

  /* ============================================================
     Application State
     ============================================================ */
  const state = {
    fileBuffer: null,        // Original ArrayBuffer of uploaded file
    fileName: '',            // Original filename
    fileSize: 0,             // File size in bytes
    fileType: '',            // 'pcap' or 'pcapng'
    globalHeader: null,      // Parsed global header
    rawPackets: [],          // Raw parsed packets from parser
    decodedPackets: [],      // Decoded packets with protocol info
    alerts: [],              // Threat detection alerts
    filteredPackets: [],     // Currently filtered/displayed packets
    selectedPacketIndex: -1, // Currently selected packet
    sortColumn: null,        // Current sort column
    sortDirection: 'asc',    // Current sort direction
    activeTab: 'dashboard',  // Current active tab
    alertFilter: 'all',     // Current alert severity filter
    
    // Feature instances
    networkGraph: null,
    geoMap: null,
    streamViewer: null,
    payloadInspector: null,
    reportGenerator: null,
    streams: []
  };

  /* ============================================================
     DOM References
     ============================================================ */
  const dom = {
    // Upload
    uploadZone: document.getElementById('uploadZone'),
    dropzone: document.getElementById('dropzone'),
    fileInput: document.getElementById('fileInput'),

    // Progress
    progressOverlay: document.getElementById('progressOverlay'),
    progressText: document.getElementById('progressText'),
    progressBar: document.getElementById('progressBar'),

    // Navigation
    tabsBar: document.getElementById('tabsBar'),
    statusDot: document.getElementById('statusDot'),
    statusText: document.getElementById('statusText'),

    // Stats
    statTotalPackets: document.getElementById('statTotalPackets'),
    statProtocols: document.getElementById('statProtocols'),
    statAlerts: document.getElementById('statAlerts'),
    statDuration: document.getElementById('statDuration'),
    statBytes: document.getElementById('statBytes'),
    statRate: document.getElementById('statRate'),

    // Badges
    packetBadge: document.getElementById('packetBadge'),
    alertBadge: document.getElementById('alertBadge'),

    // Packets
    packetTableBody: document.getElementById('packetTableBody'),
    packetFilter: document.getElementById('packetFilter'),
    filteredCount: document.getElementById('filteredCount'),
    totalCount: document.getElementById('totalCount'),
    packetDetailCard: document.getElementById('packetDetailCard'),
    packetDetailTitle: document.getElementById('packetDetailTitle'),
    packetDetailBody: document.getElementById('packetDetailBody'),

    // Alerts
    alertsContainer: document.getElementById('alertsContainer'),
    alertCount: document.getElementById('alertCount'),
    noAlertsState: document.getElementById('noAlertsState'),
    dashboardAlertsSummary: document.getElementById('dashboardAlertsSummary'),
    alertsSummaryBar: document.getElementById('alertsSummaryBar'),
    dashboardTopAlerts: document.getElementById('dashboardTopAlerts'),

    // Export
    exportFileName: document.getElementById('exportFileName'),
    exportFileInfo: document.getElementById('exportFileInfo'),
    btnExportOriginal: document.getElementById('btnExportOriginal'),
    btnExportJSON: document.getElementById('btnExportJSON'),
    btnExportCSV: document.getElementById('btnExportCSV'),
  };

  /* ============================================================
     Utility Functions
     ============================================================ */

  /** Format bytes into human-readable string */
  function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const k = 1024;
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + units[i];
  }

  /** Format duration in seconds to human-readable */
  function formatDuration(seconds) {
    if (seconds < 1) return (seconds * 1000).toFixed(0) + 'ms';
    if (seconds < 60) return seconds.toFixed(1) + 's';
    if (seconds < 3600) {
      const m = Math.floor(seconds / 60);
      const s = Math.floor(seconds % 60);
      return m + 'm ' + s + 's';
    }
    const h = Math.floor(seconds / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    return h + 'h ' + m + 'm';
  }

  /** Format number with commas */
  function formatNumber(num) {
    return num.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  }

  /** Get protocol CSS class */
  function getProtocolClass(protocol) {
    if (!protocol) return '';
    const p = protocol.toLowerCase();
    if (p === 'dns') return 'proto-dns';
    if (p === 'http' || p === 'https') return 'proto-http';
    if (p === 'tcp') return 'proto-tcp';
    if (p === 'udp') return 'proto-udp';
    if (p === 'icmp') return 'proto-icmp';
    if (p === 'arp') return 'proto-arp';
    if (p === 'tls' || p === 'ssl') return 'proto-tls';
    return '';
  }

  /** Get protocol badge class */
  function getProtocolBadgeClass(protocol) {
    if (!protocol) return 'protocol-badge--other';
    const p = protocol.toLowerCase();
    if (p === 'dns') return 'protocol-badge--dns';
    if (p === 'http' || p === 'https') return 'protocol-badge--http';
    if (p === 'tcp') return 'protocol-badge--tcp';
    if (p === 'udp') return 'protocol-badge--udp';
    if (p === 'icmp') return 'protocol-badge--icmp';
    if (p === 'arp') return 'protocol-badge--arp';
    if (p === 'tls' || p === 'ssl') return 'protocol-badge--tls';
    return 'protocol-badge--other';
  }

  /** Escape HTML entities */
  function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
  }

  /** Format a protocol field value for display, handling objects/arrays */
  function formatFieldValue(key, value) {
    if (value === null || value === undefined) return escapeHtml('—');
    
    // Primitives
    if (typeof value !== 'object') return escapeHtml(String(value));
    
    // Uint8Array / ArrayBuffer - show length
    if (value instanceof Uint8Array || value instanceof ArrayBuffer) {
      return escapeHtml(`[${value.byteLength || value.length} bytes]`);
    }

    // Array of primitives
    if (Array.isArray(value)) {
      return escapeHtml(value.join(', '));
    }

    // TCP Flags object {SYN: true, ACK: false, ...} → "[SYN, ACK]"
    const lowerKey = key.toLowerCase();
    if (lowerKey === 'flags') {
      const active = Object.entries(value).filter(([, v]) => v).map(([k]) => k);
      return escapeHtml('[' + (active.length > 0 ? active.join(', ') : 'none') + ']');
    }

    // HTTP Headers object → "Key: Value, ..."
    if (lowerKey === 'headers') {
      const pairs = Object.entries(value).map(([k, v]) => `${k}: ${v}`);
      if (pairs.length === 0) return escapeHtml('(empty)');
      return '<div style="margin-top:4px">' + 
        pairs.map(p => `<div style="padding:1px 0;color:#a1a1aa;font-size:11px">${escapeHtml(p)}</div>`).join('') +
        '</div>';
    }

    // Generic object → "key: value, key: value"
    const entries = Object.entries(value);
    if (entries.length === 0) return escapeHtml('{}');
    return escapeHtml(entries.map(([k, v]) => `${k}: ${v}`).join(', '));
  }

  /** Detect file type from buffer */
  function detectFileType(buffer) {
    const view = new DataView(buffer);
    const magic = view.getUint32(0, true);

    // PCAP magic numbers (little-endian and big-endian, microsecond and nanosecond variants)
    if (magic === 0xa1b2c3d4 || magic === 0xd4c3b2a1 ||
        magic === 0xa1b23c4d || magic === 0x4d3cb2a1) {
      return 'pcap';
    }

    // PCAPNG Section Header Block type
    if (magic === 0x0a0d0d0a) {
      return 'pcapng';
    }

    // Also check big-endian PCAPNG
    const magicBE = view.getUint32(0, false);
    if (magicBE === 0x0a0d0d0a) {
      return 'pcapng';
    }

    return null;
  }

  /* ============================================================
     Progress Management
     ============================================================ */
  function showProgress(text, percent) {
    dom.progressOverlay.classList.add('active');
    dom.progressText.textContent = text;
    if (percent !== undefined) {
      dom.progressBar.style.width = percent + '%';
    }
  }

  function hideProgress() {
    dom.progressOverlay.classList.remove('active');
    dom.progressBar.style.width = '0%';
  }

  function updateStatus(text, active) {
    dom.statusText.textContent = text;
    if (active) {
      dom.statusDot.classList.add('active');
    } else {
      dom.statusDot.classList.remove('active');
    }
  }

  /* ============================================================
     Tab Management
     ============================================================ */
  function switchTab(tabName) {
    state.activeTab = tabName;

    // Update tab buttons (support both old .tab-btn and new .nav-item)
    document.querySelectorAll('.tab-btn, .nav-item').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.tab === tabName);
    });

    // Convert tab name to camel case for panel ID (e.g. network-graph -> NetworkGraph)
    const camelTab = tabName.replace(/-([a-z])/g, g => g[1].toUpperCase());
    const expectedPanelId = 'panel' + camelTab.charAt(0).toUpperCase() + camelTab.slice(1);

    // Update panels
    document.querySelectorAll('.tab-panel').forEach(panel => {
      panel.classList.toggle('active', panel.id === expectedPanelId);
    });

    // Trigger chart rendering when switching to visualization tabs
    if (tabName === 'visualizations' && state.decodedPackets.length > 0) {
      renderAllCharts();
    }
    
    // Network Graph rendering
    if (tabName === 'network-graph' && state.decodedPackets.length > 0) {
      if (!state.networkGraph) {
        state.networkGraph = new window.NetworkGraph('networkGraphCanvas');
        state.networkGraph.render(state.decodedPackets);
      }
    }
    
    // GeoMap rendering
    if (tabName === 'geo-map' && state.decodedPackets.length > 0) {
      if (!state.geoMap) {
        state.geoMap = new window.GeoMap('geoMapCanvas');
        state.geoMap.render(state.decodedPackets);
      }
    }
    
    // Streams rendering
    if (tabName === 'streams' && state.decodedPackets.length > 0) {
      if (!state.streamViewer) {
        state.streamViewer = new window.StreamViewer();
        state.streams = state.streamViewer.extractStreams(state.decodedPackets, state.rawPackets);
        populateStreamDropdown();
      }
    }
  }

  /* ============================================================
     File Upload Handling
     ============================================================ */
  function setupUpload() {
    // Click to browse
    dom.dropzone.addEventListener('click', () => dom.fileInput.click());

    // File input change
    dom.fileInput.addEventListener('change', (e) => {
      if (e.target.files.length > 0) {
        handleFile(e.target.files[0]);
      }
    });

    // Drag and drop
    dom.dropzone.addEventListener('dragover', (e) => {
      e.preventDefault();
      dom.dropzone.classList.add('dragover');
    });

    dom.dropzone.addEventListener('dragleave', () => {
      dom.dropzone.classList.remove('dragover');
    });

    dom.dropzone.addEventListener('drop', (e) => {
      e.preventDefault();
      dom.dropzone.classList.remove('dragover');
      if (e.dataTransfer.files.length > 0) {
        handleFile(e.dataTransfer.files[0]);
      }
    });
  }

  /** Main file handling pipeline */
  async function handleFile(file) {
    state.fileName = file.name;
    state.fileSize = file.size;

    showProgress('Reading file...', 10);

    try {
      // Read file as ArrayBuffer
      const buffer = await file.arrayBuffer();
      state.fileBuffer = buffer;

      // Detect file type
      const fileType = detectFileType(buffer);
      if (!fileType) {
        hideProgress();
        alert('Unsupported file format. Please upload a .pcap or .pcapng file.');
        return;
      }
      state.fileType = fileType;

      showProgress('Parsing packets...', 30);

      // Parse with appropriate parser
      await new Promise(resolve => setTimeout(resolve, 50)); // Let UI update

      let parsed;
      if (fileType === 'pcap') {
        const parser = new window.PcapParser();
        parsed = parser.parse(buffer);
      } else {
        const parser = new window.PcapngParser();
        parsed = parser.parse(buffer);
      }

      state.globalHeader = parsed.globalHeader;
      state.rawPackets = parsed.packets;

      showProgress('Decoding protocols...', 50);
      await new Promise(resolve => setTimeout(resolve, 50));

      // Decode all packets
      const decoder = new window.ProtocolDecoder();
      state.decodedPackets = [];

      for (let i = 0; i < state.rawPackets.length; i++) {
        const raw = state.rawPackets[i];
        try {
          const decoded = decoder.decode(raw.data);
          decoded.index = i;
          decoded.timestamp = raw.timestamp;
          decoded.rawLength = raw.originalLength;
          state.decodedPackets.push(decoded);
        } catch (err) {
          // If decoding fails, create a minimal entry
          state.decodedPackets.push({
            index: i,
            timestamp: raw.timestamp,
            rawLength: raw.originalLength,
            layers: [],
            summary: 'Decode error',
            protocol: 'Unknown',
            srcIP: '?',
            dstIP: '?',
            srcPort: null,
            dstPort: null,
            length: raw.originalLength,
            info: 'Failed to decode packet'
          });
        }

        // Progress updates every 500 packets
        if (i % 500 === 0) {
          const pct = 50 + Math.floor((i / state.rawPackets.length) * 20);
          showProgress(`Decoding protocols... (${i}/${state.rawPackets.length})`, pct);
          await new Promise(resolve => setTimeout(resolve, 0));
        }
      }

      showProgress('Analyzing threats...', 75);
      await new Promise(resolve => setTimeout(resolve, 50));

      // Run threat detection
      const detector = new window.ThreatDetector();
      state.alerts = detector.analyze(state.decodedPackets);

      showProgress('Rendering UI...', 90);
      await new Promise(resolve => setTimeout(resolve, 50));

      // Apply initial filter (show all)
      state.filteredPackets = [...state.decodedPackets];

      // Transition to analysis view
      dom.uploadZone.style.display = 'none';
      dom.tabsBar.style.display = 'flex';

      // Update all UI components
      updateStats();
      renderPacketTable();
      renderAlerts();
      renderProtocolSummary();
      renderConnections();
      updateExportPanel();
      updateBadges();
      updateSidebarFileInfo();

      // Show dashboard
      switchTab('dashboard');

      // Render dashboard charts
      setTimeout(() => {
        renderDashboardCharts();
      }, 100);

      hideProgress();
      updateStatus(`${state.fileName} — ${formatNumber(state.decodedPackets.length)} packets`, true);

      // Save to history
      saveToHistory();

    } catch (err) {
      hideProgress();
      console.error('Error processing file:', err);
      alert('Error processing file: ' + err.message);
    }
  }

  /* ============================================================
     Statistics Update
     ============================================================ */
  function updateStats() {
    const packets = state.decodedPackets;
    if (packets.length === 0) return;

    // Total packets
    dom.statTotalPackets.textContent = formatNumber(packets.length);

    // Unique protocols
    const protocols = new Set(packets.map(p => p.protocol));
    dom.statProtocols.textContent = protocols.size;

    // Alerts
    dom.statAlerts.textContent = state.alerts.length;

    // Duration
    const timestamps = packets.map(p => p.timestamp).filter(t => t && !isNaN(t.getTime()));
    if (timestamps.length >= 2) {
      const sorted = timestamps.sort((a, b) => a - b);
      const durationSec = (sorted[sorted.length - 1] - sorted[0]) / 1000;
      dom.statDuration.textContent = formatDuration(durationSec);

      // Packets per second
      const rate = durationSec > 0 ? (packets.length / durationSec).toFixed(1) : packets.length;
      dom.statRate.textContent = rate;
    } else {
      dom.statDuration.textContent = 'N/A';
      dom.statRate.textContent = 'N/A';
    }

    // Total bytes
    const totalBytes = packets.reduce((sum, p) => sum + (p.rawLength || p.length || 0), 0);
    dom.statBytes.textContent = formatBytes(totalBytes);
    
    // Update live stats bar
    const lsBar = document.getElementById('liveStatsBar');
    if (lsBar) {
      lsBar.style.display = 'flex';
      document.getElementById('lsTotal').textContent = formatNumber(state.decodedPackets.length);
      document.getElementById('lsFiltered').textContent = formatNumber(state.filteredPackets.length);
      document.getElementById('lsAlerts').textContent = formatNumber(state.alerts.length);
      
      // Rough memory estimation
      const memMB = Math.round((state.fileSize + (state.decodedPackets.length * 1000)) / (1024 * 1024));
      document.getElementById('lsMemory').textContent = `~${memMB} MB`;
    }
  }

  function updateBadges() {
    dom.packetBadge.textContent = formatNumber(state.decodedPackets.length);
    dom.packetBadge.style.display = 'inline-flex';

    if (state.alerts.length > 0) {
      dom.alertBadge.textContent = state.alerts.length;
      dom.alertBadge.style.display = 'inline-flex';
    }
  }

  /* ============================================================
     Packet Table Rendering
     ============================================================ */
  function renderPacketTable() {
    const packets = state.filteredPackets;
    const tbody = dom.packetTableBody;
    tbody.innerHTML = '';

    dom.filteredCount.textContent = formatNumber(packets.length);
    dom.totalCount.textContent = formatNumber(state.decodedPackets.length);

    // For performance, limit direct DOM rendering to first 2000 packets
    const renderLimit = Math.min(packets.length, 2000);

    const fragment = document.createDocumentFragment();

    // Reference time (first packet)
    const refTime = state.decodedPackets.length > 0 && state.decodedPackets[0].timestamp
      ? state.decodedPackets[0].timestamp.getTime() : 0;

    for (let i = 0; i < renderLimit; i++) {
      const pkt = packets[i];
      const tr = document.createElement('tr');

      // Check if this packet is flagged by any alert
      const isSuspicious = state.alerts.some(a =>
        a.packetIndices && a.packetIndices.includes(pkt.index)
      );

      let rowClass = getProtocolClass(pkt.protocol);
      if (isSuspicious) rowClass = 'proto-suspicious';
      if (rowClass) tr.className = rowClass;

      // Calculate relative time
      let timeStr = '';
      if (pkt.timestamp && !isNaN(pkt.timestamp.getTime())) {
        if (refTime) {
          timeStr = ((pkt.timestamp.getTime() - refTime) / 1000).toFixed(6);
        } else {
          timeStr = pkt.timestamp.toISOString().substr(11, 12);
        }
      }

      tr.innerHTML = `
        <td>${pkt.index + 1}</td>
        <td>${timeStr}</td>
        <td>${escapeHtml(pkt.srcIP || '?')}</td>
        <td>${escapeHtml(pkt.dstIP || '?')}</td>
        <td><span class="protocol-badge ${getProtocolBadgeClass(pkt.protocol)}">${escapeHtml(pkt.protocol || '?')}</span></td>
        <td>${pkt.rawLength || pkt.length || 0}</td>
        <td>${escapeHtml(pkt.info || pkt.summary || '')}</td>
      `;

      tr.dataset.packetIndex = pkt.index;
      tr.addEventListener('click', () => selectPacket(pkt.index));
      fragment.appendChild(tr);
    }

    tbody.appendChild(fragment);

    if (packets.length > renderLimit) {
      const notice = document.createElement('tr');
      notice.innerHTML = `<td colspan="7" style="text-align:center; color: var(--text-muted); padding: var(--space-md);">
        Showing ${formatNumber(renderLimit)} of ${formatNumber(packets.length)} packets. Use the filter to narrow results.
      </td>`;
      tbody.appendChild(notice);
    }
  }

  /* ============================================================
     Packet Filtering
     ============================================================ */
  function applyFilter(query) {
    if (!query || query.trim() === '') {
      state.filteredPackets = [...state.decodedPackets];
    } else {
      const q = query.toLowerCase().trim();

      state.filteredPackets = state.decodedPackets.filter(pkt => {
        // Simple text-based filtering
        const fields = [
          pkt.srcIP,
          pkt.dstIP,
          pkt.protocol,
          pkt.info,
          pkt.summary,
          pkt.srcPort ? pkt.srcPort.toString() : '',
          pkt.dstPort ? pkt.dstPort.toString() : '',
        ].map(f => (f || '').toLowerCase());

        // Check for structured filters
        if (q.includes('==')) {
          const parts = q.split('||').map(p => p.trim());
          return parts.some(part => {
            const [key, value] = part.split('==').map(s => s.trim());
            if (!key || !value) return false;

            switch (key) {
              case 'ip.src':
              case 'src':
                return (pkt.srcIP || '').toLowerCase() === value;
              case 'ip.dst':
              case 'dst':
                return (pkt.dstIP || '').toLowerCase() === value;
              case 'ip':
                return (pkt.srcIP || '').toLowerCase() === value ||
                       (pkt.dstIP || '').toLowerCase() === value;
              case 'protocol':
              case 'proto':
                return (pkt.protocol || '').toLowerCase() === value;
              case 'port':
                return pkt.srcPort == value || pkt.dstPort == value;
              case 'srcport':
              case 'sport':
                return pkt.srcPort == value;
              case 'dstport':
              case 'dport':
                return pkt.dstPort == value;
              default:
                return false;
            }
          });
        }

        // Plain text search
        return fields.some(f => f.includes(q));
      });
    }

    renderPacketTable();
  }

  /* ============================================================
     Packet Selection & Detail View
     ============================================================ */
  function selectPacket(index) {
    state.selectedPacketIndex = index;
    const pkt = state.decodedPackets[index];
    if (!pkt) return;

    // Highlight selected row
    document.querySelectorAll('.packet-table tbody tr.selected').forEach(tr => {
      tr.classList.remove('selected');
    });
    const row = document.querySelector(`.packet-table tbody tr[data-packet-index="${index}"]`);
    if (row) row.classList.add('selected');

    // Show detail panel
    dom.packetDetailCard.style.display = 'block';
    dom.packetDetailTitle.textContent = `Packet #${index + 1} — ${pkt.protocol || 'Unknown'}`;

    // Build detail view
    let html = '';

    if (pkt.layers && pkt.layers.length > 0) {
      pkt.layers.forEach((layer, li) => {
        html += `<div class="packet-detail__layer">
          <div class="packet-detail__layer-header" onclick="this.querySelector('.arrow').classList.toggle('expanded'); this.nextElementSibling.classList.toggle('expanded');">
            <span class="arrow expanded">▶</span>
            <span>${escapeHtml(layer.name || 'Layer ' + li)}</span>
          </div>
          <div class="packet-detail__layer-body expanded">`;

        if (layer.fields) {
          for (const [key, value] of Object.entries(layer.fields)) {
            const displayKey = key.replace(/([A-Z])/g, ' $1').replace(/^./, s => s.toUpperCase());
            const displayValue = formatFieldValue(key, value);
            html += `<div class="packet-detail__field">
              <span class="packet-detail__field-name">${escapeHtml(displayKey)}</span>
              <span class="packet-detail__field-value">${displayValue}</span>
            </div>`;
          }
        }

        html += `</div></div>`;
      });
    }

    // Hex dump / Payload Inspector
    const rawPacket = state.rawPackets[index];
    if (rawPacket && rawPacket.data) {
      html += `<div class="packet-detail__layer">
        <div class="packet-detail__layer-header" onclick="this.querySelector('.arrow').classList.toggle('expanded'); this.nextElementSibling.classList.toggle('expanded');">
          <span class="arrow expanded">▼</span>
          <span>Payload Inspector (${rawPacket.data.length} bytes)</span>
        </div>
        <div class="packet-detail__layer-body expanded">
          <div id="packetPayloadInspector" style="height:400px; width:100%;"></div>
        </div>
      </div>`;
    }

    dom.packetDetailBody.innerHTML = html;
    
    // Initialize Payload Inspector if data exists
    if (rawPacket && rawPacket.data) {
      if (!state.payloadInspector) state.payloadInspector = new window.PayloadInspector();
      // Use setTimeout to ensure DOM is updated before rendering
      setTimeout(() => {
        state.payloadInspector.render('packetPayloadInspector', rawPacket.data, pkt.layers);
      }, 0);
    }

    // Scroll to detail panel
    dom.packetDetailCard.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  /** Generate hex dump display */
  function generateHexDump(data) {
    const lines = [];
    const maxBytes = Math.min(data.length, 512); // Limit display to 512 bytes

    for (let i = 0; i < maxBytes; i += 16) {
      const offset = i.toString(16).padStart(8, '0');
      let hex = '';
      let ascii = '';

      for (let j = 0; j < 16; j++) {
        if (i + j < maxBytes) {
          const byte = data[i + j];
          hex += byte.toString(16).padStart(2, '0') + ' ';
          ascii += (byte >= 32 && byte <= 126) ? String.fromCharCode(byte) : '.';
        } else {
          hex += '   ';
          ascii += ' ';
        }
        if (j === 7) hex += ' ';
      }

      lines.push(
        `<span class="offset">${offset}</span>  ` +
        `<span class="hex-byte">${hex}</span> ` +
        `<span class="ascii">${ascii}</span>`
      );
    }

    if (data.length > maxBytes) {
      lines.push(`<span class="offset">... truncated (${data.length - maxBytes} more bytes)</span>`);
    }

    return lines.join('\n');
  }

  /* ============================================================
     Alerts Rendering
     ============================================================ */
  function renderAlerts() {
    const alerts = state.alerts;
    dom.alertCount.textContent = alerts.length;

    if (alerts.length === 0) {
      dom.noAlertsState.style.display = 'flex';
      dom.dashboardAlertsSummary.style.display = 'none';
      return;
    }

    dom.noAlertsState.style.display = 'none';
    dom.dashboardAlertsSummary.style.display = 'block';

    // Render alerts summary on dashboard
    const summary = {};
    alerts.forEach(a => {
      summary[a.severity] = (summary[a.severity] || 0) + 1;
    });

    const severityColors = {
      critical: 'var(--severity-critical)',
      high: 'var(--severity-high)',
      medium: 'var(--severity-medium)',
      low: 'var(--severity-low)',
    };

    dom.alertsSummaryBar.innerHTML = Object.entries(summary)
      .sort((a, b) => {
        const order = { critical: 0, high: 1, medium: 2, low: 3 };
        return order[a[0]] - order[b[0]];
      })
      .map(([sev, count]) => `
        <div class="alerts-summary-item">
          <span class="alerts-summary-item__dot" style="background: ${severityColors[sev]};"></span>
          ${count} ${sev.charAt(0).toUpperCase() + sev.slice(1)}
        </div>
      `).join('');

    // Render top 3 alerts on dashboard
    renderAlertCards(dom.dashboardTopAlerts, alerts.slice(0, 3));

    // Render all alerts on alerts tab
    renderAlertCards(dom.alertsContainer, filterAlertsBySeverity(alerts, state.alertFilter));
  }

  function filterAlertsBySeverity(alerts, severity) {
    if (severity === 'all') return alerts;
    return alerts.filter(a => a.severity === severity);
  }

  function renderAlertCards(container, alerts) {
    container.innerHTML = alerts.map(alert => `
      <div class="alert-card alert-card--${alert.severity}">
        <div class="alert-card__header">
          <div class="alert-card__title">
            <span class="severity-badge severity-badge--${alert.severity}">${alert.severity}</span>
            ${escapeHtml(alert.title)}
          </div>
          <div class="alert-card__category">${escapeHtml(alert.category)}</div>
        </div>
        <div class="alert-card__description">${escapeHtml(alert.description)}</div>
        <div class="alert-card__meta">
          <span>🔗 IPs: ${(alert.affectedIPs || []).join(', ')}</span>
          <span>📦 ${(alert.packetIndices || []).length} packets matched</span>
        </div>
      </div>
    `).join('');
  }

  /* ============================================================
     Visualization Rendering
     ============================================================ */
  function renderDashboardCharts() {
    if (state.decodedPackets.length === 0) return;
    const viz = new window.Visualizations();

    const protocolData = viz.prepareProtocolData(state.decodedPackets);
    viz.renderProtocolDonut('chartProtocolDashboard', protocolData);

    const timelineData = viz.prepareTimelineData(state.decodedPackets);
    viz.renderTimeline('chartTimelineDashboard', timelineData);
  }

  function renderAllCharts() {
    if (state.decodedPackets.length === 0) return;
    const viz = new window.Visualizations();

    const protocolData = viz.prepareProtocolData(state.decodedPackets);
    viz.renderProtocolDonut('chartProtocol', protocolData);

    const timelineData = viz.prepareTimelineData(state.decodedPackets);
    viz.renderTimeline('chartTimeline', timelineData);

    const topTalkers = viz.prepareTopTalkers(state.decodedPackets);
    viz.renderTopTalkers('chartTopTalkers', topTalkers);

    const portData = viz.preparePortData(state.decodedPackets);
    viz.renderPortActivity('chartPorts', portData);

    const sizes = state.decodedPackets.map(p => p.rawLength || p.length || 0);
    viz.renderPacketSizes('chartSizes', sizes);
  }

  /* ============================================================
     Export Functionality
     ============================================================ */
  function updateExportPanel() {
    dom.exportFileName.textContent = state.fileName;
    dom.exportFileInfo.textContent =
      `${formatBytes(state.fileSize)} • ${formatNumber(state.decodedPackets.length)} packets • ${state.fileType.toUpperCase()} format`;
    dom.btnExportOriginal.disabled = false;
    dom.btnExportJSON.disabled = false;
    dom.btnExportCSV.disabled = false;
    
    const btnPdf = document.getElementById('btnGenerateReport');
    if (btnPdf) btnPdf.disabled = false;
  }

  function exportOriginalFile() {
    if (!state.fileBuffer) return;
    const blob = new Blob([state.fileBuffer]);
    downloadBlob(blob, state.fileName || 'capture.pcap');
  }

  function exportJSON() {
    const report = {
      fileName: state.fileName,
      fileSize: state.fileSize,
      fileType: state.fileType,
      captureInfo: state.globalHeader,
      totalPackets: state.decodedPackets.length,
      alerts: state.alerts.map(a => ({
        severity: a.severity,
        title: a.title,
        description: a.description,
        category: a.category,
        affectedIPs: a.affectedIPs,
        packetCount: (a.packetIndices || []).length,
      })),
      packets: state.decodedPackets.slice(0, 5000).map(p => ({
        index: p.index,
        timestamp: p.timestamp ? p.timestamp.toISOString() : null,
        source: p.srcIP,
        destination: p.dstIP,
        protocol: p.protocol,
        length: p.rawLength || p.length,
        info: p.info || p.summary,
        srcPort: p.srcPort,
        dstPort: p.dstPort,
      })),
    };

    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    downloadBlob(blob, state.fileName.replace(/\.[^.]+$/, '') + '_report.json');
  }

  function exportCSV() {
    const headers = ['No', 'Time', 'Source', 'Destination', 'Protocol', 'Length', 'Info'];
    const refTime = state.decodedPackets.length > 0 && state.decodedPackets[0].timestamp
      ? state.decodedPackets[0].timestamp.getTime() : 0;

    const rows = state.decodedPackets.map(pkt => {
      let timeStr = '';
      if (pkt.timestamp && !isNaN(pkt.timestamp.getTime())) {
        timeStr = refTime ? ((pkt.timestamp.getTime() - refTime) / 1000).toFixed(6) : pkt.timestamp.toISOString();
      }
      return [
        pkt.index + 1,
        timeStr,
        pkt.srcIP || '',
        pkt.dstIP || '',
        pkt.protocol || '',
        pkt.rawLength || pkt.length || 0,
        (pkt.info || pkt.summary || '').replace(/"/g, '""'),
      ].map(v => `"${v}"`).join(',');
    });

    const csv = [headers.join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv' });
    downloadBlob(blob, state.fileName.replace(/\.[^.]+$/, '') + '_packets.csv');
  }

  function downloadBlob(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }
  
  function generatePDFReport() {
    if (state.decodedPackets.length === 0) return;
    if (!state.reportGenerator) state.reportGenerator = new window.ReportGenerator();
    
    // Prepare connections data
    const convos = {};
    state.decodedPackets.forEach(p => {
      if (!p.srcIP || !p.dstIP) return;
      const ips = [p.srcIP, p.dstIP].sort();
      const key = `${ips[0]}-${ips[1]}-${p.protocol || 'Unknown'}`;
      if (!convos[key]) {
        convos[key] = { src: ips[0], dst: ips[1], protocol: p.protocol || 'Unknown', packets: 0, bytes: 0 };
      }
      convos[key].packets++;
      convos[key].bytes += (p.rawLength || p.length || 0);
    });
    
    const viz = new window.Visualizations();
    
    state.reportGenerator.generate({
      fileName: state.fileName,
      fileSize: state.fileSize,
      totalPackets: state.decodedPackets.length,
      duration: dom.statDuration.textContent,
      totalBytes: state.decodedPackets.reduce((sum, p) => sum + (p.rawLength || p.length || 0), 0),
      rate: dom.statRate.textContent,
      protocols: Array.from(document.querySelectorAll('.proto-pill')).map(el => ({
        name: el.querySelector('span:nth-child(2)').textContent,
        count: parseInt(el.querySelector('.proto-pill__count').textContent.replace(/,/g, '')),
        pct: el.querySelector('.proto-pill__pct').textContent.replace('%', '')
      })),
      alerts: state.alerts,
      topTalkers: viz.prepareTopTalkers(state.decodedPackets),
      connections: Object.values(convos).sort((a,b) => b.packets - a.packets),
    });
  }
  
  /* ============================================================
     Streams Functionality
     ============================================================ */
  function populateStreamDropdown() {
    const select = document.getElementById('streamSelect');
    if (!select) return;
    
    select.innerHTML = '<option value="">-- Select a Stream --</option>';
    
    // Sort streams by packets desc, limit to top 100
    const sorted = [...state.streams].sort((a,b) => b.totalPackets - a.totalPackets).slice(0, 100);
    
    sorted.forEach((s) => {
      const hasPayload = s.packets.some(p => p.data && p.data.length > 0);
      
      const option = document.createElement('option');
      option.value = s.id;
      option.textContent = `[${s.protocol}] ${s.client.ip}:${s.client.port} ↔ ${s.server.ip}:${s.server.port} (${s.totalPackets} pkts)`;
      if (hasPayload) option.textContent += ' 📄';
      select.appendChild(option);
    });
    
    select.addEventListener('change', (e) => {
      const id = e.target.value;
      if (!id) return;
      const stream = state.streams.find(s => s.id === id);
      if (stream && state.streamViewer) {
        state.streamViewer.renderStream('streamViewerContainer', stream);
      }
    });
  }

  /* ============================================================
     Sorting
     ============================================================ */
  function sortPackets(column) {
    if (state.sortColumn === column) {
      state.sortDirection = state.sortDirection === 'asc' ? 'desc' : 'asc';
    } else {
      state.sortColumn = column;
      state.sortDirection = 'asc';
    }

    // Clear sort indicators
    document.querySelectorAll('.packet-table th').forEach(th => {
      th.classList.remove('sorted-asc', 'sorted-desc');
    });

    const th = document.querySelector(`.packet-table th[data-sort="${column}"]`);
    if (th) {
      th.classList.add(state.sortDirection === 'asc' ? 'sorted-asc' : 'sorted-desc');
    }

    const dir = state.sortDirection === 'asc' ? 1 : -1;

    state.filteredPackets.sort((a, b) => {
      let va, vb;
      switch (column) {
        case 'no': va = a.index; vb = b.index; break;
        case 'time': va = a.timestamp ? a.timestamp.getTime() : 0; vb = b.timestamp ? b.timestamp.getTime() : 0; break;
        case 'source': va = a.srcIP || ''; vb = b.srcIP || ''; break;
        case 'destination': va = a.dstIP || ''; vb = b.dstIP || ''; break;
        case 'protocol': va = a.protocol || ''; vb = b.protocol || ''; break;
        case 'length': va = a.rawLength || a.length || 0; vb = b.rawLength || b.length || 0; break;
        case 'info': va = a.info || a.summary || ''; vb = b.info || b.summary || ''; break;
        default: return 0;
      }
      if (typeof va === 'string') return va.localeCompare(vb) * dir;
      return (va - vb) * dir;
    });

    renderPacketTable();
  }

  /* ============================================================
     Event Binding
     ============================================================ */
  function bindEvents() {
    // Tab switching
    document.querySelectorAll('.tab-btn, .nav-item').forEach(btn => {
      if (!btn.dataset.tab) return;
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    });

    // Alert filter
    document.querySelectorAll('.filter-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        state.alertFilter = btn.dataset.severity;
        document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        renderAlertCards(dom.alertsContainer, filterAlertsBySeverity(state.alerts, state.alertFilter));
      });
    });

    // Sort headers
    document.querySelectorAll('.packet-table th[data-sort]').forEach(th => {
      th.addEventListener('click', () => sortPackets(th.dataset.sort));
    });

    // Filter
    document.getElementById('btnApplyFilter').addEventListener('click', () => {
      applyFilter(dom.packetFilter.value);
    });

    dom.packetFilter.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') applyFilter(dom.packetFilter.value);
    });

    document.getElementById('btnClearFilter').addEventListener('click', () => {
      dom.packetFilter.value = '';
      applyFilter('');
    });

    // Close detail
    document.getElementById('btnCloseDetail').addEventListener('click', () => {
      dom.packetDetailCard.style.display = 'none';
      state.selectedPacketIndex = -1;
      document.querySelectorAll('.packet-table tbody tr.selected').forEach(tr => {
        tr.classList.remove('selected');
      });
    });

    // Alert filters
    document.querySelectorAll('[data-severity]').forEach(btn => {
      btn.addEventListener('click', () => {
        state.alertFilter = btn.dataset.severity;
        document.querySelectorAll('[data-severity]').forEach(b => b.style.borderColor = '');
        btn.style.borderColor = 'var(--cyan)';
        renderAlertCards(dom.alertsContainer, filterAlertsBySeverity(state.alerts, state.alertFilter));
      });
    });

    // Export buttons
    dom.btnExportOriginal.addEventListener('click', exportOriginalFile);
    dom.btnExportJSON.addEventListener('click', exportJSON);
    dom.btnExportCSV.addEventListener('click', exportCSV);
    
    const btnPdf = document.getElementById('btnGenerateReport');
    if (btnPdf) btnPdf.addEventListener('click', generatePDFReport);
  }

  /* ============================================================
     Reset / Back to Upload
     ============================================================ */
  function resetToUpload() {
    // Reset state
    state.fileBuffer = null;
    state.fileName = '';
    state.fileSize = 0;
    state.fileType = '';
    state.globalHeader = null;
    state.rawPackets = [];
    state.decodedPackets = [];
    state.alerts = [];
    state.filteredPackets = [];
    state.selectedPacketIndex = -1;
    state.sortColumn = null;
    state.activeTab = 'dashboard';
    state.alertFilter = 'all';

    // Show upload, hide analysis panels
    dom.uploadZone.style.display = '';
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));

    // Reset file input
    dom.fileInput.value = '';

    // Reset stat values
    if (dom.statTotalPackets) dom.statTotalPackets.textContent = '0';
    if (dom.statProtocols) dom.statProtocols.textContent = '0';
    if (dom.statAlerts) dom.statAlerts.textContent = '0';
    if (dom.statDuration) dom.statDuration.textContent = '—';
    if (dom.statBytes) dom.statBytes.textContent = '0 B';
    if (dom.statRate) dom.statRate.textContent = '0';

    // Clear tables
    if (dom.packetTableBody) dom.packetTableBody.innerHTML = '';
    if (dom.packetDetailCard) dom.packetDetailCard.style.display = 'none';

    // Reset badges
    const pb = document.getElementById('packetBadge');
    const ab = document.getElementById('alertBadge');
    if (pb) pb.style.display = 'none';
    if (ab) ab.style.display = 'none';

    // Reset sidebar file info
    const sfi = document.getElementById('sidebarFileInfo');
    if (sfi) sfi.style.display = 'none';

    // Clear protocol summary
    const ps = document.getElementById('protocolSummary');
    if (ps) ps.innerHTML = '';

    // Clear connections
    const cb = document.getElementById('connectionsBody');
    if (cb) cb.innerHTML = '';
    const ncs = document.getElementById('noConnectionsState');
    if (ncs) ncs.style.display = '';
    
    // Hide live stats
    const ls = document.getElementById('liveStatsBar');
    if (ls) ls.style.display = 'none';
    
    // Clear graph/map instances
    if (state.networkGraph) {
      state.networkGraph.destroy();
      state.networkGraph = null;
    }
    if (state.geoMap) {
      state.geoMap.destroy();
      state.geoMap = null;
    }
    state.streamViewer = null;
    state.payloadInspector = null;
    state.streams = [];
    
    const svContainer = document.getElementById('streamViewerContainer');
    if (svContainer) svContainer.innerHTML = '<div class="stream-empty" style="padding:60px 20px; text-align:center; color:var(--text-3);">Select a TCP stream from the dropdown above to reconstruct the conversation.</div>';
    
    // Reset nav active state
    document.querySelectorAll('.nav-item').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.tab === 'dashboard');
    });

    updateStatus('Ready — Upload a .pcap or .pcapng file', false);
  }

  /* ============================================================
     Protocol Summary (Dashboard)
     ============================================================ */
  function renderProtocolSummary() {
    const container = document.getElementById('protocolSummary');
    if (!container) return;

    const counts = {};
    state.decodedPackets.forEach(p => {
      const proto = p.protocol || 'Other';
      counts[proto] = (counts[proto] || 0) + 1;
    });

    const total = state.decodedPackets.length;
    const protoColors = {
      TCP: 'var(--proto-tcp)', UDP: 'var(--proto-udp)', DNS: 'var(--proto-dns)',
      HTTP: 'var(--proto-http)', ICMP: 'var(--proto-icmp)', ARP: 'var(--proto-arp)',
      TLS: 'var(--proto-tls)',
    };

    const sorted = Object.entries(counts).sort((a, b) => b[1] - a[1]);
    container.innerHTML = sorted.map(([proto, count]) => {
      const pct = ((count / total) * 100).toFixed(1);
      const color = protoColors[proto] || 'var(--text-3)';
      return `<div class="proto-pill">
        <span class="proto-pill__dot" style="background:${color}"></span>
        <span>${proto}</span>
        <span class="proto-pill__count">${formatNumber(count)}</span>
        <span class="proto-pill__pct">${pct}%</span>
      </div>`;
    }).join('');
  }

  /* ============================================================
     Connections Tab
     ============================================================ */
  function renderConnections() {
    const tbody = document.getElementById('connectionsBody');
    const emptyState = document.getElementById('noConnectionsState');
    if (!tbody) return;

    const convos = {};
    state.decodedPackets.forEach(p => {
      if (!p.srcIP || !p.dstIP) return;
      // Normalize key so A->B and B->A are same conversation
      const ips = [p.srcIP, p.dstIP].sort();
      const key = `${ips[0]}-${ips[1]}-${p.protocol || 'Unknown'}`;
      if (!convos[key]) {
        convos[key] = {
          src: ips[0], dst: ips[1], protocol: p.protocol || 'Unknown',
          packets: 0, bytes: 0, firstTs: p.timestamp, lastTs: p.timestamp
        };
      }
      convos[key].packets++;
      convos[key].bytes += (p.rawLength || p.length || 0);
      if (p.timestamp && p.timestamp < convos[key].firstTs) convos[key].firstTs = p.timestamp;
      if (p.timestamp && p.timestamp > convos[key].lastTs) convos[key].lastTs = p.timestamp;
    });

    const sorted = Object.values(convos).sort((a, b) => b.packets - a.packets);

    if (sorted.length === 0) {
      if (emptyState) emptyState.style.display = '';
      return;
    }
    if (emptyState) emptyState.style.display = 'none';

    tbody.innerHTML = sorted.slice(0, 100).map(c => {
      const dur = c.lastTs && c.firstTs
        ? formatDuration((c.lastTs.getTime() - c.firstTs.getTime()) / 1000)
        : '—';
      return `<tr>
        <td>${c.src}</td><td>${c.dst}</td>
        <td><span class="protocol-badge protocol-badge--${c.protocol.toLowerCase()}">${c.protocol}</span></td>
        <td>${formatNumber(c.packets)}</td>
        <td>${formatBytes(c.bytes)}</td>
        <td>${dur}</td>
      </tr>`;
    }).join('');
  }

  /* ============================================================
     Sidebar File Info
     ============================================================ */
  function updateSidebarFileInfo() {
    const el = document.getElementById('sidebarFileInfo');
    const nameEl = document.getElementById('sidebarFileName');
    const metaEl = document.getElementById('sidebarFileMeta');
    if (!el || !nameEl || !metaEl) return;

    nameEl.textContent = state.fileName;
    metaEl.textContent = `${formatBytes(state.fileSize)} · ${formatNumber(state.decodedPackets.length)} pkts`;
    el.style.display = '';
  }

  /* ============================================================
     Keyboard Shortcuts
     ============================================================ */
  function setupKeyboardShortcuts() {
    document.addEventListener('keydown', (e) => {
      // Don't trigger when typing in inputs
      if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA') return;

      // Ctrl+O — open file
      if ((e.ctrlKey || e.metaKey) && e.key === 'o') {
        e.preventDefault();
        dom.fileInput.click();
        return;
      }

      // Escape — back to upload
      if (e.key === 'Escape') {
        resetToUpload();
        return;
      }

      // 1-6 — switch tabs (only when file loaded)
      if (state.decodedPackets.length === 0) return;
      const tabMap = { '1': 'dashboard', '2': 'packets', '3': 'alerts', '4': 'visualizations', '5': 'connections', '6': 'export' };
      if (tabMap[e.key]) {
        switchTab(tabMap[e.key]);
      }
    });
  }

  /* ============================================================
     Capture History Integration
     ============================================================ */
  const captureHistory = new window.CaptureHistory();

  async function saveToHistory() {
    try {
      const packets = state.decodedPackets;
      const timestamps = packets.map(p => p.timestamp).filter(t => t && !isNaN(t.getTime()));
      let duration = '—';
      let rate = 0;
      if (timestamps.length >= 2) {
        const sorted = timestamps.sort((a, b) => a - b);
        const sec = (sorted[sorted.length - 1] - sorted[0]) / 1000;
        duration = formatDuration(sec);
        rate = sec > 0 ? (packets.length / sec).toFixed(1) : packets.length;
      }
      const totalBytes = packets.reduce((sum, p) => sum + (p.rawLength || p.length || 0), 0);

      await captureHistory.save({
        fileName: state.fileName,
        fileSize: state.fileSize,
        fileBuffer: state.fileBuffer,
        decodedPackets: state.decodedPackets,
        alerts: state.alerts,
        stats: { duration, totalBytes, rate },
      });
    } catch (e) {
      console.warn('Failed to save to history:', e);
    }
  }

  async function renderHistory() {
    const section = document.getElementById('historySection');
    const list = document.getElementById('historyList');
    if (!section || !list) return;

    try {
      const items = await captureHistory.list();
      if (items.length === 0) {
        section.style.display = 'none';
        return;
      }

      section.style.display = '';
      list.innerHTML = items.map(item => {
        const alertClass = item.alertCount > 0 ? 'history-card__alerts--danger' : 'history-card__alerts--clean';
        const alertText = item.alertCount > 0 ? `${item.alertCount} alerts` : 'Clean';
        const alertIcon = item.alertCount > 0 ? '⚠' : '✓';
        const time = CaptureHistory.formatDate(item.timestamp);
        const size = CaptureHistory.formatBytes(item.fileSize);
        const protos = (item.protocols || []).slice(0, 4).join(', ');

        return `<div class="history-card" data-history-id="${item.id}">
          <div class="history-card__icon">📄</div>
          <div class="history-card__info">
            <div class="history-card__name">${item.fileName}</div>
            <div class="history-card__meta">
              <span>${size}</span>
              <span>${item.packetCount} pkts</span>
              <span class="history-card__alerts ${alertClass}">${alertIcon} ${alertText}</span>
              ${protos ? `<span>${protos}</span>` : ''}
            </div>
          </div>
          <span class="history-card__time">${time}</span>
          <button class="history-card__delete" data-delete-id="${item.id}" title="Delete">✕</button>
        </div>`;
      }).join('');

      // Bind click events
      list.querySelectorAll('.history-card').forEach(card => {
        card.addEventListener('click', (e) => {
          // Don't trigger on delete button click
          if (e.target.closest('.history-card__delete')) return;
          loadFromHistory(card.dataset.historyId);
        });
      });

      list.querySelectorAll('.history-card__delete').forEach(btn => {
        btn.addEventListener('click', async (e) => {
          e.stopPropagation();
          await captureHistory.delete(btn.dataset.deleteId);
          renderHistory();
        });
      });

    } catch (e) {
      console.warn('Failed to load history:', e);
      section.style.display = 'none';
    }
  }

  async function loadFromHistory(id) {
    try {
      const record = await captureHistory.load(id);
      if (!record || !record.fileBuffer) {
        alert('Capture data not found. It may have been cleared.');
        return;
      }

      // Set state from the saved record
      state.fileBuffer = record.fileBuffer;
      state.fileName = record.fileName;
      state.fileSize = record.fileSize;

      // Re-process the file using the stored buffer
      await processFile(state.fileBuffer, state.fileName);
    } catch (e) {
      console.error('Failed to load from history:', e);
      alert('Failed to load capture: ' + e.message);
    }
  }

  // processFile wrapper that extracts the actual processing from handleFile
  async function processFile(arrayBuffer, fileName) {
    try {
      showProgress('Detecting format...', 10);
      state.fileBuffer = arrayBuffer;
      state.fileName = fileName;
      state.fileSize = arrayBuffer.byteLength;

      // Detect format
      const view = new DataView(arrayBuffer);
      const magic = view.getUint32(0, false);

      let parsed;
      if (magic === 0x0A0D0D0A) {
        state.fileType = 'pcapng';
        showProgress('Parsing PCAPNG...', 25);
        await new Promise(r => setTimeout(r, 30));
        const parser = new window.PcapngParser();
        parsed = parser.parse(arrayBuffer);
      } else {
        state.fileType = 'pcap';
        showProgress('Parsing PCAP...', 25);
        await new Promise(r => setTimeout(r, 30));
        const parser = new window.PcapParser();
        parsed = parser.parse(arrayBuffer);
      }

      state.globalHeader = parsed.globalHeader;
      state.rawPackets = parsed.packets;

      showProgress('Decoding protocols...', 50);
      await new Promise(r => setTimeout(r, 30));

      const decoder = new window.ProtocolDecoder();
      state.decodedPackets = state.rawPackets.map((raw, i) => {
        try {
          const decoded = decoder.decode(raw.data);
          decoded.no = i + 1;
          decoded.timestamp = raw.timestamp;
          decoded.rawLength = raw.originalLength;
          return decoded;
        } catch {
          return {
            no: i + 1, timestamp: raw.timestamp,
            rawLength: raw.originalLength,
            srcIP: '?', dstIP: '?', protocol: 'Unknown',
            layers: [], summary: 'Decode error', info: 'Failed to decode',
            srcPort: null, dstPort: null, length: raw.originalLength,
          };
        }
      });

      showProgress('Running threat detection...', 75);
      await new Promise(r => setTimeout(r, 30));

      const detector = new window.ThreatDetector();
      state.alerts = detector.analyze(state.decodedPackets);

      showProgress('Rendering UI...', 90);
      await new Promise(r => setTimeout(r, 50));

      state.filteredPackets = [...state.decodedPackets];

      dom.uploadZone.style.display = 'none';
      dom.tabsBar.style.display = 'flex';

      updateStats();
      renderPacketTable();
      renderAlerts();
      renderProtocolSummary();
      renderConnections();
      updateExportPanel();
      updateBadges();
      updateSidebarFileInfo();

      switchTab('dashboard');
      setTimeout(() => renderDashboardCharts(), 100);

      hideProgress();
      updateStatus(`${state.fileName} — ${formatNumber(state.decodedPackets.length)} packets`, true);
    } catch (err) {
      hideProgress();
      console.error('Error processing file:', err);
      alert('Error processing file: ' + err.message);
    }
  }

  /* ============================================================
     Initialization
     ============================================================ */
  function init() {
    setupUpload();
    bindEvents();
    setupKeyboardShortcuts();

    // Back / New Capture buttons
    const btnNew = document.getElementById('btnNewCapture');
    if (btnNew) btnNew.addEventListener('click', () => { resetToUpload(); renderHistory(); });

    const btnBackDash = document.getElementById('btnBackFromDashboard');
    if (btnBackDash) btnBackDash.addEventListener('click', () => { resetToUpload(); renderHistory(); });

    // Clickable alert KPI -> jump to alerts tab
    const kpiAlerts = document.getElementById('kpiAlerts');
    if (kpiAlerts) kpiAlerts.addEventListener('click', () => switchTab('alerts'));

    // Clear history button
    const btnClearHist = document.getElementById('btnClearHistory');
    if (btnClearHist) {
      btnClearHist.addEventListener('click', async () => {
        if (confirm('Clear all capture history?')) {
          await captureHistory.clearAll();
          renderHistory();
        }
      });
    }

    updateStatus('Ready — Upload a .pcap or .pcapng file', false);

    // Load history on startup
    renderHistory();
  }

  // Boot
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

})();
