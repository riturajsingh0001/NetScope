'use strict';

class StreamViewer {
  constructor() {
    this.escapeHtml = this.escapeHtml.bind(this);
  }

  /**
   * Extract TCP/UDP streams from decoded packets.
   * @param {Array} decodedPackets - decoded packet objects
   * @param {Array} rawPackets - raw packet objects with .data (Uint8Array)
   */
  extractStreams(decodedPackets, rawPackets) {
    const streams = new Map();
    rawPackets = rawPackets || [];
    
    // Generate stream ID from a packet
    const getStreamId = (p) => {
      if (!p.srcIP || !p.dstIP || !p.srcPort || !p.dstPort) return null;
      // Sort endpoints to get consistent ID for both directions
      const ep1 = `${p.srcIP}:${p.srcPort}`;
      const ep2 = `${p.dstIP}:${p.dstPort}`;
      const eps = [ep1, ep2].sort();
      return `${p.protocol || 'Unknown'}-${eps[0]}-${eps[1]}`;
    };

    // Extract TCP/UDP payload from raw packet data
    const extractPayload = (rawData, p) => {
      const linkHeaderLen = (p._linkHeaderLen !== undefined) ? p._linkHeaderLen : 14;
      if (!rawData || rawData.length < linkHeaderLen + 20) return null;
      try {
        // IP header length from IHL field
        const ipVersionIHL = rawData[linkHeaderLen];
        const ipHeaderLen = (ipVersionIHL & 0x0f) * 4;
        if (ipHeaderLen < 20) return null;
        const ipTotalLength = (rawData[linkHeaderLen + 2] << 8) | rawData[linkHeaderLen + 3];
        
        let transportHeaderLen = 0;
        if (p.protocol === 'TCP' || p.protocol === 'HTTP' || p.protocol === 'TLS') {
          // TCP data offset from byte 12 of TCP header
          const tcpStart = linkHeaderLen + ipHeaderLen;
          if (rawData.length <= tcpStart + 12) return null;
          transportHeaderLen = ((rawData[tcpStart + 12] >> 4) & 0x0f) * 4;
        } else if (p.protocol === 'UDP') {
          transportHeaderLen = 8;
        } else {
          return null;
        }
        
        const payloadStart = linkHeaderLen + ipHeaderLen + transportHeaderLen;
        const payloadEnd = Math.min(rawData.length, linkHeaderLen + ipTotalLength);
        
        if (payloadStart >= payloadEnd) return null;
        return rawData.slice(payloadStart, payloadEnd);
      } catch (e) {
        return null;
      }
    };

    decodedPackets.forEach((p, idx) => {
      // Only process TCP/UDP packets with ports
      if (p.protocol !== 'TCP' && p.protocol !== 'UDP' && p.protocol !== 'HTTP' && p.protocol !== 'TLS' && p.protocol !== 'DNS') return;
      
      const id = getStreamId(p);
      if (!id) return;
      
      if (!streams.has(id)) {
        // Assume the one with lower port or the first one we see is the server
        const isSrcServer = p.srcPort < p.dstPort;
        streams.set(id, {
          id: id,
          client: { ip: isSrcServer ? p.dstIP : p.srcIP, port: isSrcServer ? p.dstPort : p.srcPort },
          server: { ip: isSrcServer ? p.srcIP : p.dstIP, port: isSrcServer ? p.srcPort : p.dstPort },
          protocol: p.protocol,
          packets: [],
          totalPackets: 0,
          totalBytes: 0,
          startTime: p.timestamp,
          endTime: p.timestamp
        });
      }
      
      const stream = streams.get(id);
      stream.totalPackets++;
      stream.totalBytes += (p.rawLength || p.length || 0);
      if (p.timestamp < stream.startTime) stream.startTime = p.timestamp;
      if (p.timestamp > stream.endTime) stream.endTime = p.timestamp;
      
      // Determine direction relative to client
      const direction = (p.srcIP === stream.client.ip && p.srcPort === stream.client.port) ? 'client' : 'server';
      
      // Extract TCP flags
      let tcpFlags = '';
      if (p.layers) {
        const tcpLayer = p.layers.find(l => l.name === 'TCP');
        if (tcpLayer && tcpLayer.fields && tcpLayer.fields.flags) {
          const f = tcpLayer.fields.flags;
          // flags is an object like {SYN: true, ACK: false, ...}
          if (typeof f === 'object' && !Array.isArray(f)) {
            tcpFlags = Object.entries(f).filter(([, v]) => v).map(([k]) => k).join(',');
          } else if (Array.isArray(f)) {
            tcpFlags = f.join(',');
          } else {
            tcpFlags = String(f);
          }
        }
      }
      
      // Try to extract payload from raw packet data
      let payload = null;
      const rawPkt = rawPackets[idx];
      if (rawPkt && rawPkt.data) {
        payload = extractPayload(rawPkt.data, p);
      }
      
      // Always add the packet entry (for flags display even without payload)
      stream.packets.push({
        direction,
        timestamp: p.timestamp,
        flags: tcpFlags,
        data: payload,
        info: p.info || p.summary || ''
      });
    });

    // Calculate duration
    for (let stream of streams.values()) {
      stream.duration = stream.endTime && stream.startTime ? 
        stream.endTime.getTime() - stream.startTime.getTime() : 0;
    }

    return Array.from(streams.values());
  }

  escapeHtml(str) {
    if (!str) return '';
    return str
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  uint8ArrayToString(u8a) {
    if (!u8a) return '';
    // Basic ASCII conversion, replacing non-printables with '.'
    let str = '';
    for (let i = 0; i < u8a.length; i++) {
      const b = u8a[i];
      if (b >= 32 && b <= 126) {
        str += String.fromCharCode(b);
      } else if (b === 10 || b === 13 || b === 9) { // newline, cr, tab
        str += String.fromCharCode(b);
      } else {
        str += '.';
      }
    }
    return str;
  }

  getPayloadText(stream) {
    let result = '';
    stream.packets.forEach(p => {
      if (p.data) {
        result += this.uint8ArrayToString(p.data);
      }
    });
    return result;
  }

  getPayloadHex(stream) {
    let result = '';
    stream.packets.forEach(p => {
      if (!p.data || p.data.length === 0) return;
      
      let hex = '';
      let ascii = '';
      for (let i = 0; i < p.data.length; i++) {
        const b = p.data[i];
        hex += b.toString(16).padStart(2, '0') + ' ';
        ascii += (b >= 32 && b <= 126) ? String.fromCharCode(b) : '.';
        
        if ((i + 1) % 16 === 0) {
          result += hex.padEnd(48, ' ') + ' | ' + ascii + '\n';
          hex = ''; ascii = '';
        }
      }
      if (hex) {
        result += hex.padEnd(48, ' ') + ' | ' + ascii + '\n';
      }
      result += '\n';
    });
    return result;
  }

  renderStream(containerId, stream) {
    const container = document.getElementById(containerId);
    if (!container) return;
    
    // Clear container
    container.innerHTML = '';
    
    // Create header
    const header = document.createElement('div');
    header.className = 'stream-header';
    header.innerHTML = `
      <div class="stream-title">Stream: ${stream.client.ip}:${stream.client.port} ↔ ${stream.server.ip}:${stream.server.port} (${stream.protocol})</div>
      <div class="stream-meta">${stream.totalPackets} packets · ${this.formatBytes(stream.totalBytes)} · ${stream.duration}ms</div>
    `;
    container.appendChild(header);
    
    // Controls
    const controls = document.createElement('div');
    controls.className = 'stream-controls';
    controls.innerHTML = `
      <div class="btn-group">
        <button class="btn btn--sm active" data-view="chat">Conversation</button>
        <button class="btn btn--sm" data-view="text">Raw Text</button>
        <button class="btn btn--sm" data-view="hex">Hex Dump</button>
      </div>
      <button class="btn btn--sm btn--ghost" id="btnCopyStream">Copy Content</button>
    `;
    container.appendChild(controls);
    
    // View containers
    const chatView = document.createElement('div');
    chatView.className = 'stream-view stream-view--chat active';
    
    const textView = document.createElement('div');
    textView.className = 'stream-view stream-view--text';
    const textPre = document.createElement('pre');
    textPre.textContent = this.getPayloadText(stream);
    textView.appendChild(textPre);
    
    const hexView = document.createElement('div');
    hexView.className = 'stream-view stream-view--hex';
    const hexPre = document.createElement('pre');
    hexPre.textContent = this.getPayloadHex(stream);
    hexView.appendChild(hexPre);
    
    // Populate chat view
    if (stream.packets.length === 0) {
      chatView.innerHTML = '<div class="stream-empty">No payload data in this stream.</div>';
    } else {
      let currentDir = null;
      let currentMsgDiv = null;
      let currentPre = null;
      let currentPayloadText = '';
      
      stream.packets.forEach(p => {
        const dir = p.direction; // 'client' or 'server'
        const hasData = p.data && p.data.length > 0;
        
        // For packets with no payload, show a brief flag-only indicator
        if (!hasData) {
          if (p.flags) {
            const flagLine = document.createElement('div');
            flagLine.style.cssText = 'text-align:center; font-size:11px; color:#71717a; padding:2px 0; font-family:var(--mono)';
            flagLine.textContent = `── ${dir === 'client' ? '→' : '←'} [${p.flags}] ──`;
            chatView.appendChild(flagLine);
            currentDir = null; // reset so next payload starts a new bubble
          }
          return;
        }
        
        const txt = this.uint8ArrayToString(p.data);
        
        // If direction changed, start new message bubble
        if (dir !== currentDir) {
          currentDir = dir;
          currentMsgDiv = document.createElement('div');
          currentMsgDiv.className = `stream-msg stream-msg--${dir}`;
          
          const label = document.createElement('div');
          label.className = 'stream-msg-label';
          label.textContent = dir === 'client' 
            ? `Client (${stream.client.ip}:${stream.client.port})` 
            : `Server (${stream.server.ip}:${stream.server.port})`;
          
          currentPre = document.createElement('pre');
          currentMsgDiv.appendChild(label);
          currentMsgDiv.appendChild(currentPre);
          chatView.appendChild(currentMsgDiv);
          currentPayloadText = '';
        }
        
        // Append text to current message bubble
        currentPayloadText += txt;
        
        // Truncate if too long to prevent browser freeze
        if (currentPayloadText.length > 50000) {
          currentPre.textContent = currentPayloadText.substring(0, 50000) + '\n\n... [TRUNCATED] ...';
        } else {
          currentPre.textContent = currentPayloadText;
        }
      });
      
      if (chatView.childNodes.length === 0) {
        chatView.innerHTML = '<div class="stream-empty">Only control packets (SYN/ACK/FIN) with no payload.</div>';
      }
    }
    
    container.appendChild(chatView);
    container.appendChild(textView);
    container.appendChild(hexView);
    
    // Bind view toggles
    controls.querySelectorAll('.btn-group .btn').forEach(btn => {
      btn.addEventListener('click', (e) => {
        controls.querySelectorAll('.btn-group .btn').forEach(b => b.classList.remove('active'));
        e.target.classList.add('active');
        
        const view = e.target.dataset.view;
        chatView.classList.toggle('active', view === 'chat');
        textView.classList.toggle('active', view === 'text');
        hexView.classList.toggle('active', view === 'hex');
      });
    });
    
    // Bind copy button
    const copyBtn = controls.querySelector('#btnCopyStream');
    if (copyBtn) {
      copyBtn.addEventListener('click', () => {
        const activeViewBtn = controls.querySelector('.btn-group .btn.active');
        const view = activeViewBtn ? activeViewBtn.dataset.view : 'chat';
        let textToCopy = '';
        
        if (view === 'text' || view === 'chat') {
          textToCopy = this.getPayloadText(stream);
        } else if (view === 'hex') {
          textToCopy = this.getPayloadHex(stream);
        }
        
        if (navigator.clipboard) {
          navigator.clipboard.writeText(textToCopy).then(() => {
            const orig = copyBtn.textContent;
            copyBtn.textContent = 'Copied!';
            setTimeout(() => { copyBtn.textContent = orig; }, 2000);
          });
        }
      });
    }
  }

  formatBytes(bytes) {
    if (!bytes || bytes === 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB'];
    const k = 1024;
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + units[i];
  }
}

// Add CSS for stream viewer
const style = document.createElement('style');
style.textContent = `
.stream-header {
  padding: 12px 16px;
  background: var(--bg-1);
  border-bottom: 1px solid var(--border);
  border-radius: var(--radius) var(--radius) 0 0;
}
.stream-title { font-weight: 600; font-size: 0.95rem; color: var(--text); }
.stream-meta { font-size: 0.8rem; color: var(--text-3); font-family: var(--mono); margin-top: 4px; }
.stream-controls {
  display: flex; justify-content: space-between; align-items: center;
  padding: 10px 16px; background: var(--bg-0); border-bottom: 1px solid var(--border);
}
.stream-view {
  display: none; height: 500px; overflow-y: auto; padding: 16px;
  background: #111113; font-family: var(--mono); font-size: 13px; color: #a1a1aa;
}
.stream-view.active { display: block; }
.stream-view pre { margin: 0; white-space: pre-wrap; word-wrap: break-word; }
.stream-view--hex pre { white-space: pre; }
.stream-msg { margin-bottom: 16px; padding: 12px; border-radius: 6px; max-width: 90%; }
.stream-msg pre { color: #e4e4e7; }
.stream-msg--client {
  background: rgba(167, 139, 250, 0.1); border-left: 3px solid #a78bfa; margin-right: auto;
}
.stream-msg--server {
  background: rgba(52, 211, 153, 0.1); border-left: 3px solid #34d399; margin-left: auto;
}
.stream-msg-label { font-size: 0.75rem; font-family: var(--sans); font-weight: 600; margin-bottom: 6px; opacity: 0.7; }
.stream-empty { color: var(--text-3); font-style: italic; text-align: center; padding: 40px; }
`;
document.head.appendChild(style);

window.StreamViewer = StreamViewer;
