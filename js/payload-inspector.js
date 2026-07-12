'use strict';

class PayloadInspector {
  constructor() {
    this.escapeHtml = this.escapeHtml.bind(this);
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

  render(containerId, packetData, layers) {
    const container = document.getElementById(containerId);
    if (!container) return;
    
    container.innerHTML = '';
    
    if (!packetData || packetData.length === 0) {
      container.innerHTML = '<div class="pi-empty">No packet data available.</div>';
      return;
    }

    // Truncate to avoid browser crash
    const maxLen = 65536;
    const isTruncated = packetData.length > maxLen;
    const data = isTruncated ? packetData.slice(0, maxLen) : packetData;

    // Create layout
    const wrapper = document.createElement('div');
    wrapper.className = 'pi-wrapper';
    
    // Header/Search
    const header = document.createElement('div');
    header.className = 'pi-header';
    header.innerHTML = `
      <div class="pi-search-box">
        <input type="text" id="piSearchInput" placeholder="Search (e.g. GET or ff d8)">
        <div class="pi-search-toggles">
          <button class="pi-btn active" data-mode="text">Text</button>
          <button class="pi-btn" data-mode="hex">Hex</button>
        </div>
        <div class="pi-search-results" id="piSearchResults"></div>
      </div>
    `;
    
    // Main Content Area
    const main = document.createElement('div');
    main.className = 'pi-main';
    
    // Hex Dump Area
    const hexDump = document.createElement('div');
    hexDump.className = 'pi-hexdump';
    
    // Side Panel (Decoding & Info)
    const sidePanel = document.createElement('div');
    sidePanel.className = 'pi-sidepanel';
    sidePanel.innerHTML = `
      <div class="pi-panel-section">
        <h4>Selection Info</h4>
        <div id="piSelectionInfo" class="pi-info-content">Select bytes to see details</div>
      </div>
      <div class="pi-panel-section">
        <h4>Decoding</h4>
        <div id="piDecodingContent" class="pi-info-content">No specific encoding detected.</div>
      </div>
    `;
    
    main.appendChild(hexDump);
    main.appendChild(sidePanel);
    wrapper.appendChild(header);
    wrapper.appendChild(main);
    
    // Footer
    if (isTruncated) {
      const footer = document.createElement('div');
      footer.className = 'pi-footer pi-warning';
      footer.textContent = `Warning: Payload truncated. Showing first ${maxLen} bytes of ${packetData.length} total.`;
      wrapper.appendChild(footer);
    }
    
    container.appendChild(wrapper);

    // Build the hex dump HTML
    this.buildHexDump(data, hexDump);
    
    this.setupInteractions(wrapper, data);
  }

  buildHexDump(data, container) {
    let html = '';
    
    for (let i = 0; i < data.length; i += 16) {
      const chunk = data.slice(i, i + 16);
      
      // Offset
      html += `<span class="pi-offset">${i.toString(16).padStart(4, '0')}</span>  `;
      
      // Hex
      let hexHtml = '';
      for (let j = 0; j < 16; j++) {
        if (j < chunk.length) {
          const hex = chunk[j].toString(16).padStart(2, '0');
          // Add extra space at 8 bytes
          const space = j === 7 ? '  ' : ' ';
          hexHtml += `<span class="pi-byte pi-byte-hex" data-idx="${i+j}">${hex}</span>${space}`;
        } else {
          hexHtml += j === 7 ? '    ' : '   ';
        }
      }
      html += `<span class="pi-hex-group">${hexHtml}</span> `;
      
      // ASCII
      let asciiHtml = '';
      for (let j = 0; j < chunk.length; j++) {
        const b = chunk[j];
        const char = (b >= 32 && b <= 126) ? String.fromCharCode(b) : '.';
        asciiHtml += `<span class="pi-byte pi-byte-ascii" data-idx="${i+j}">${this.escapeHtml(char)}</span>`;
      }
      html += `<span class="pi-ascii-group">${asciiHtml}</span>\n`;
    }
    
    container.innerHTML = `<pre>${html}</pre>`;
  }

  setupInteractions(wrapper, data) {
    const hexDump = wrapper.querySelector('.pi-hexdump');
    const infoPanel = wrapper.querySelector('#piSelectionInfo');
    const decodingPanel = wrapper.querySelector('#piDecodingContent');
    const searchInput = wrapper.querySelector('#piSearchInput');
    const searchToggles = wrapper.querySelectorAll('.pi-search-toggles .pi-btn');
    const searchResults = wrapper.querySelector('#piSearchResults');
    
    let isSelecting = false;
    let startIdx = -1;
    let endIdx = -1;
    let searchMode = 'text';

    // Hover sync
    hexDump.addEventListener('mouseover', (e) => {
      if (e.target.classList.contains('pi-byte')) {
        const idx = e.target.dataset.idx;
        wrapper.querySelectorAll(`.pi-byte[data-idx="${idx}"]`).forEach(el => el.classList.add('hover'));
        
        if (isSelecting) {
          endIdx = parseInt(idx);
          this.updateSelection(wrapper, startIdx, endIdx);
        }
      }
    });
    
    hexDump.addEventListener('mouseout', (e) => {
      if (e.target.classList.contains('pi-byte')) {
        const idx = e.target.dataset.idx;
        wrapper.querySelectorAll(`.pi-byte[data-idx="${idx}"]`).forEach(el => el.classList.remove('hover'));
      }
    });

    // Selection
    hexDump.addEventListener('mousedown', (e) => {
      if (e.target.classList.contains('pi-byte')) {
        isSelecting = true;
        startIdx = parseInt(e.target.dataset.idx);
        endIdx = startIdx;
        this.updateSelection(wrapper, startIdx, endIdx);
      } else {
        // Clicked outside, clear selection
        wrapper.querySelectorAll('.pi-byte.selected').forEach(el => el.classList.remove('selected'));
        infoPanel.innerHTML = 'Select bytes to see details';
        decodingPanel.innerHTML = 'No specific encoding detected.';
      }
    });

    document.addEventListener('mouseup', () => {
      if (isSelecting) {
        isSelecting = false;
        this.analyzeSelection(wrapper, data, startIdx, endIdx);
      }
    });

    // Search Toggle
    searchToggles.forEach(btn => {
      btn.addEventListener('click', (e) => {
        searchToggles.forEach(b => b.classList.remove('active'));
        e.target.classList.add('active');
        searchMode = e.target.dataset.mode;
        this.performSearch(wrapper, data, searchInput.value, searchMode);
      });
    });

    // Search Input
    searchInput.addEventListener('input', (e) => {
      this.performSearch(wrapper, data, e.target.value, searchMode);
    });
  }

  updateSelection(wrapper, start, end) {
    if (start > end) {
      const temp = start; start = end; end = temp;
    }
    
    wrapper.querySelectorAll('.pi-byte').forEach(el => {
      const idx = parseInt(el.dataset.idx);
      if (idx >= start && idx <= end) el.classList.add('selected');
      else el.classList.remove('selected');
    });
  }

  analyzeSelection(wrapper, data, start, end) {
    if (start > end) { const t = start; start = end; end = t; }
    const len = end - start + 1;
    const chunk = data.slice(start, end + 1);
    
    const infoPanel = wrapper.querySelector('#piSelectionInfo');
    const decodingPanel = wrapper.querySelector('#piDecodingContent');
    
    // Build Info
    let info = `<strong>Range:</strong> ${start} - ${end} (${len} bytes)<br><br>`;
    
    // Hex string
    const hexArr = Array.from(chunk).map(b => b.toString(16).padStart(2, '0'));
    info += `<strong>Hex:</strong> ${hexArr.join(' ')}<br>`;
    
    // ASCII string
    const asciiStr = Array.from(chunk).map(b => (b >= 32 && b <= 126) ? String.fromCharCode(b) : '.').join('');
    info += `<strong>ASCII:</strong> ${this.escapeHtml(asciiStr)}<br>`;
    
    infoPanel.innerHTML = info;

    // Detect file types / encodings
    let decoding = '';
    
    // Magic numbers
    const hexStr = hexArr.join('').toLowerCase();
    const txtStr = Array.from(chunk).map(b => String.fromCharCode(b)).join('');
    
    if (hexStr.startsWith('ffd8ff')) decoding += '<div class="pi-detect">JPEG Image Detected</div>';
    if (hexStr.startsWith('89504e47')) decoding += '<div class="pi-detect">PNG Image Detected</div>';
    if (hexStr.startsWith('47494638')) decoding += '<div class="pi-detect">GIF Image Detected</div>';
    if (hexStr.startsWith('25504446')) decoding += '<div class="pi-detect">PDF Document Detected</div>';
    if (hexStr.startsWith('1f8b')) decoding += '<div class="pi-detect">GZIP Compressed Data Detected</div>';
    if (hexStr.startsWith('504b0304')) decoding += '<div class="pi-detect">ZIP/DOCX Archive Detected</div>';
    
    // Check if valid base64
    if (txtStr.length >= 8 && /^[A-Za-z0-9+/=]+$/.test(txtStr)) {
      try {
        const decoded = atob(txtStr);
        // Only show if it decodes to something somewhat printable
        if (/[A-Za-z0-9\s{}<>]/.test(decoded)) {
          decoding += `<strong>Base64 Decoded:</strong><br><pre class="pi-pre">${this.escapeHtml(decoded)}</pre>`;
        }
      } catch (e) {}
    }
    
    // Check if URL encoded
    if (txtStr.includes('%') && txtStr.length > 3) {
      try {
        const decoded = decodeURIComponent(txtStr);
        if (decoded !== txtStr) {
          decoding += `<strong>URL Decoded:</strong><br><pre class="pi-pre">${this.escapeHtml(decoded)}</pre>`;
        }
      } catch (e) {}
    }
    
    if (!decoding) decoding = 'No specific encoding detected.';
    decodingPanel.innerHTML = decoding;
  }

  performSearch(wrapper, data, query, mode) {
    // Clear previous
    wrapper.querySelectorAll('.pi-byte.highlight').forEach(el => el.classList.remove('highlight'));
    const resultsPanel = wrapper.querySelector('#piSearchResults');
    
    if (!query) {
      resultsPanel.textContent = '';
      return;
    }
    
    let matches = [];
    
    if (mode === 'text') {
      const q = query.toLowerCase();
      // Simple sliding window search
      for (let i = 0; i <= data.length - q.length; i++) {
        let match = true;
        for (let j = 0; j < q.length; j++) {
          if (String.fromCharCode(data[i+j]).toLowerCase() !== q[j]) {
            match = false; break;
          }
        }
        if (match) {
          matches.push({ start: i, end: i + q.length - 1 });
        }
      }
    } else if (mode === 'hex') {
      const qBytes = query.replace(/\s+/g, '').match(/.{1,2}/g);
      if (qBytes) {
        const target = qBytes.map(h => parseInt(h, 16));
        for (let i = 0; i <= data.length - target.length; i++) {
          let match = true;
          for (let j = 0; j < target.length; j++) {
            if (data[i+j] !== target[j]) {
              match = false; break;
            }
          }
          if (match) {
            matches.push({ start: i, end: i + target.length - 1 });
          }
        }
      }
    }
    
    // Highlight
    matches.forEach(m => {
      for (let i = m.start; i <= m.end; i++) {
        wrapper.querySelectorAll(`.pi-byte[data-idx="${i}"]`).forEach(el => el.classList.add('highlight'));
      }
    });
    
    resultsPanel.textContent = `${matches.length} matches`;
    
    // Scroll to first match
    if (matches.length > 0) {
      const firstEl = wrapper.querySelector(`.pi-byte[data-idx="${matches[0].start}"]`);
      if (firstEl) firstEl.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
  }
}

// Styles
const style = document.createElement('style');
style.textContent = `
.pi-wrapper { display: flex; flex-direction: column; height: 100%; border: 1px solid var(--border); border-radius: var(--radius); overflow: hidden; }
.pi-header { padding: 12px; background: var(--bg-1); border-bottom: 1px solid var(--border); }
.pi-search-box { display: flex; gap: 10px; align-items: center; }
.pi-search-box input { flex: 1; padding: 6px 12px; background: var(--bg-0); border: 1px solid var(--border); border-radius: 4px; color: var(--text); font-family: var(--mono); }
.pi-search-toggles { display: flex; background: var(--bg-0); border-radius: 4px; border: 1px solid var(--border); overflow: hidden; }
.pi-btn { padding: 6px 12px; border: none; background: transparent; color: var(--text-3); cursor: pointer; font-size: 12px; }
.pi-btn.active { background: var(--border); color: var(--text); }
.pi-search-results { font-size: 12px; color: var(--text-3); width: 80px; text-align: right; }
.pi-main { display: flex; flex: 1; min-height: 400px; background: #111113; }
.pi-hexdump { flex: 2; padding: 16px; overflow: auto; border-right: 1px solid var(--border); }
.pi-hexdump pre { margin: 0; font-family: monospace; font-size: 13px; line-height: 1.5; color: #a1a1aa; }
.pi-sidepanel { flex: 1; padding: 16px; overflow: auto; background: var(--bg-1); min-width: 250px; }
.pi-panel-section { margin-bottom: 24px; }
.pi-panel-section h4 { margin: 0 0 10px 0; font-size: 12px; text-transform: uppercase; letter-spacing: 1px; color: var(--text-3); }
.pi-info-content { font-size: 13px; color: var(--text); word-break: break-all; }
.pi-detect { display: inline-block; padding: 4px 8px; background: rgba(52, 211, 153, 0.2); color: #34d399; border-radius: 4px; font-size: 12px; margin-bottom: 8px; }
.pi-pre { background: var(--bg-0); padding: 8px; border-radius: 4px; margin-top: 8px; font-family: var(--mono); font-size: 12px; white-space: pre-wrap; }
.pi-footer { padding: 8px 12px; font-size: 12px; text-align: center; }
.pi-warning { background: rgba(220, 38, 38, 0.2); color: #f87171; }

.pi-offset { color: #52525b; user-select: none; }
.pi-byte { cursor: pointer; padding: 0 1px; border-radius: 2px; }
.pi-byte-ascii { cursor: text; }
.pi-byte:hover, .pi-byte.hover { background: rgba(255,255,255,0.1); color: #fff; }
.pi-byte.selected { background: rgba(167,139,250,0.3); color: #fff; }
.pi-byte.highlight { background: rgba(251,191,36,0.3); color: #fbbf24; }
.pi-hex-group { color: #a1a1aa; }
.pi-ascii-group { color: #71717a; margin-left: 10px; }
`;
document.head.appendChild(style);

window.PayloadInspector = PayloadInspector;
