/**
 * threat-detector.js
 * ===================
 * Client-side network traffic threat detection engine.
 *
 * Analyses an array of decoded packet objects and produces structured alerts
 * for suspicious patterns such as port scans, SYN floods, DNS tunneling,
 * ARP spoofing, brute-force attempts, data exfiltration, and more.
 *
 * Usage:
 *   const detector = new ThreatDetector();
 *   const alerts   = detector.analyze(decodedPackets);
 *   const summary  = detector.getSummary();
 *
 * Export: window.ThreatDetector
 */

(function () {
  'use strict';

  // ──────────────────────────────────────────────
  // Constants & thresholds
  // ──────────────────────────────────────────────

  /** Ports commonly associated with malware, backdoors, or C2 channels. */
  const SUSPICIOUS_PORTS = new Set([
    4444,   // Metasploit default listener
    5555,   // Common backdoor / Android ADB
    1337,   // "leet" / various backdoors
    31337,  // Back Orifice
    6666, 6667, 6668, 6669, // IRC — frequently used for C2
    12345   // NetBus trojan
  ]);

  /** Ports targeted in brute-force login attempts. */
  const BRUTE_FORCE_PORTS = new Set([
    22,   // SSH
    3389, // RDP
    21,   // FTP
    23,   // Telnet
    25    // SMTP
  ]);

  /** Friendly labels for brute-force target ports. */
  const BRUTE_FORCE_PORT_NAMES = {
    22: 'SSH',
    3389: 'RDP',
    21: 'FTP',
    23: 'Telnet',
    25: 'SMTP'
  };

  /** RFC 1918 private address ranges (used for exfiltration detection). */
  const PRIVATE_RANGES = [
    { prefix: '10.', mask: null },          // 10.0.0.0/8
    { prefix: '192.168.', mask: null },     // 192.168.0.0/16
    // 172.16.0.0 – 172.31.255.255
    { prefix: '172.', low: 16, high: 31 }
  ];

  // Detection thresholds — easy to tune in one place
  const THRESHOLD_PORT_SCAN          = 10;      // unique dst ports
  const THRESHOLD_SYN_FLOOD          = 50;      // SYN packets without SYN-ACK
  const THRESHOLD_DNS_QUERY_COUNT    = 100;     // queries from one source
  const THRESHOLD_DNS_NAME_LENGTH    = 50;      // chars in a single query name
  const THRESHOLD_DNS_ENTROPY        = 3.5;     // Shannon entropy for encoded data
  const THRESHOLD_BRUTE_FORCE        = 20;      // connections to auth port
  const THRESHOLD_EXFIL_BYTES        = 10 * 1024 * 1024; // 10 MB
  const THRESHOLD_ICMP_PAYLOAD       = 64;      // bytes
  const THRESHOLD_ICMP_COUNT         = 50;      // packets from one source

  // ──────────────────────────────────────────────
  // Utility helpers
  // ──────────────────────────────────────────────

  /** Auto-incrementing counter for globally unique alert IDs. */
  let _alertSeq = 0;

  /**
   * Generate a unique alert ID.
   * @returns {string} e.g. "ALERT-00042"
   */
  function generateAlertId() {
    _alertSeq += 1;
    return 'ALERT-' + String(_alertSeq).padStart(5, '0');
  }

  /**
   * Calculate the Shannon entropy of a string.
   * Higher entropy suggests encoded / encrypted data.
   * @param {string} str
   * @returns {number} bits per character
   */
  function shannonEntropy(str) {
    if (!str || str.length === 0) return 0;

    const freq = {};
    for (let i = 0; i < str.length; i++) {
      const ch = str[i];
      freq[ch] = (freq[ch] || 0) + 1;
    }

    let entropy = 0;
    const len = str.length;
    for (const ch in freq) {
      const p = freq[ch] / len;
      if (p > 0) {
        entropy -= p * Math.log2(p);
      }
    }
    return entropy;
  }

  /**
   * Determine whether an IPv4 address falls within RFC 1918 private space.
   * @param {string} ip
   * @returns {boolean}
   */
  function isPrivateIP(ip) {
    if (!ip) return false;

    // Loopback
    if (ip.startsWith('127.')) return true;

    for (const range of PRIVATE_RANGES) {
      if (range.mask === null && ip.startsWith(range.prefix)) {
        // Simple prefix match for 10.x.x.x and 192.168.x.x
        return true;
      }
      if (range.low !== undefined && ip.startsWith(range.prefix)) {
        // 172.16–31.x.x — extract second octet
        const secondOctet = parseInt(ip.split('.')[1], 10);
        if (secondOctet >= range.low && secondOctet <= range.high) {
          return true;
        }
      }
    }
    return false;
  }

  /**
   * Safely extract a numeric port value.
   * @param {*} val
   * @returns {number|null}
   */
  function toPort(val) {
    const n = Number(val);
    return Number.isFinite(n) ? n : null;
  }

  /**
   * Build a compound map key from multiple strings.
   * @param  {...string} parts
   * @returns {string}
   */
  function mapKey(...parts) {
    return parts.join('||');
  }

  /**
   * Find a layer by name in pkt.layers (supports both { name } objects and strings).
   */
  function getLayer(pkt, name) {
    if (!Array.isArray(pkt.layers)) return null;
    const target = name.toUpperCase();
    for (const l of pkt.layers) {
      if (typeof l === 'string' && l.toUpperCase() === target) return { name: l, fields: {} };
      if (l && typeof l === 'object' && l.name && l.name.toUpperCase() === target) return l;
    }
    return null;
  }

  function hasLayer(pkt, name) {
    return getLayer(pkt, name) !== null;
  }

  /**
   * Extract TCP payload text from a raw packet buffer if available.
   */
  function extractTcpPayloadText(pkt, rawPkt) {
    if (!rawPkt || !rawPkt.data) return '';
    const buf = rawPkt.data;
    const linkLen = (pkt._linkHeaderLen !== undefined) ? pkt._linkHeaderLen : 14;
    if (buf.length < linkLen + 20) return '';
    const ipHeaderLen = (buf[linkLen] & 0x0f) * 4;
    if (ipHeaderLen < 20 || buf.length < linkLen + ipHeaderLen + 20) return '';
    const tcpStart = linkLen + ipHeaderLen;
    const tcpHeaderLen = ((buf[tcpStart + 12] >> 4) & 0x0f) * 4;
    const payloadStart = tcpStart + tcpHeaderLen;
    if (payloadStart >= buf.length) return '';
    try {
      return new TextDecoder('utf-8', { fatal: false }).decode(
        buf.slice(payloadStart, Math.min(buf.length, payloadStart + 4096))
      );
    } catch (_) {
      return '';
    }
  }

  // ──────────────────────────────────────────────
  // ThreatDetector class
  // ──────────────────────────────────────────────

  /**
   * @class ThreatDetector
   * Analyses decoded network packets and raises structured alerts for
   * suspicious traffic patterns.
   */
  class ThreatDetector {
    constructor() {
      /** @type {Array<Object>} Alerts generated by the most recent analysis. */
      this._alerts = [];
    }

    // ────────────────── public API ──────────────────

    /**
     * Analyse an array of decoded packet objects and return detected alerts.
     *
     * @param {Array<Object>} decodedPackets — Each packet should contain:
     *   srcIP, dstIP, srcPort, dstPort, protocol, layers, timestamp,
     *   length, info, summary
     * @returns {Array<Object>} alerts
     */
    analyze(decodedPackets, rawPackets = []) {
      // Reset state for a fresh analysis pass
      this._alerts = [];

      if (!Array.isArray(decodedPackets) || decodedPackets.length === 0) {
        return this._alerts;
      }

      // Run every detection rule against the full packet set.
      // Each rule is responsible for pushing alerts into this._alerts.
      this._detectPortScanning(decodedPackets);
      this._detectSynFlood(decodedPackets);
      this._detectDnsTunneling(decodedPackets);
      this._detectSuspiciousPorts(decodedPackets);
      this._detectArpSpoofing(decodedPackets);
      this._detectBruteForce(decodedPackets);
      this._detectDataExfiltration(decodedPackets);
      this._detectIcmpTunneling(decodedPackets);
      this._detectCleartextCredentials(decodedPackets, rawPackets);

      return this._alerts;
    }

    /**
     * Return a statistical summary of the most recent analysis.
     *
     * @returns {{
     *   totalAlerts: number,
     *   bySeverity: {critical: number, high: number, medium: number, low: number},
     *   byCategory: Object<string, number>
     * }}
     */
    getSummary() {
      const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
      const byCategory = {};

      for (const alert of this._alerts) {
        // Tally severity
        if (bySeverity.hasOwnProperty(alert.severity)) {
          bySeverity[alert.severity] += 1;
        }
        // Tally category
        byCategory[alert.category] = (byCategory[alert.category] || 0) + 1;
      }

      return {
        totalAlerts: this._alerts.length,
        bySeverity,
        byCategory
      };
    }

    // ────────────────── internal helpers ──────────────────

    /**
     * Push a new alert onto the internal list.
     * @param {Object} fields — Partial alert; id is auto-generated.
     */
    _pushAlert(fields) {
      this._alerts.push(Object.assign({ id: generateAlertId() }, fields));
    }

    // ═══════════════════════════════════════════════
    // Rule 1 — Port Scanning Detection (medium)
    // ═══════════════════════════════════════════════

    /**
     * Flags a source IP that connects to ≥ THRESHOLD_PORT_SCAN distinct
     * destination ports on the same target.
     */
    _detectPortScanning(packets) {
      // Map: "srcIP||dstIP" → { ports: Set<number>, indices: number[] }
      const pairMap = new Map();

      packets.forEach((pkt, idx) => {
        const dstPort = toPort(pkt.dstPort);
        if (dstPort === null || !pkt.srcIP || !pkt.dstIP) return;

        // For TCP, ignore ACK/SYN-ACK packets so server responses to ephemeral
        // client ports are not misclassified as a port scan.
        const tcpLayer = getLayer(pkt, 'TCP');
        if (tcpLayer && tcpLayer.fields && tcpLayer.fields.flags && tcpLayer.fields.flags.ACK) {
          return;
        }

        const key = mapKey(pkt.srcIP, pkt.dstIP);
        if (!pairMap.has(key)) {
          pairMap.set(key, { srcIP: pkt.srcIP, dstIP: pkt.dstIP, ports: new Set(), indices: [] });
        }
        const entry = pairMap.get(key);
        entry.ports.add(dstPort);
        entry.indices.push(idx);
      });

      for (const [, entry] of pairMap) {
        if (entry.ports.size >= THRESHOLD_PORT_SCAN) {
          const sortedPorts = Array.from(entry.ports).sort((a, b) => a - b);
          this._pushAlert({
            severity: 'medium',
            title: 'Port Scan Detected',
            description:
              `Source ${entry.srcIP} probed ${entry.ports.size} unique ports on ` +
              `${entry.dstIP}. This behaviour is consistent with a port scan ` +
              `attempting to enumerate open services.`,
            category: 'Scanning',
            affectedIPs: [entry.srcIP, entry.dstIP],
            packetIndices: entry.indices,
            timestamp: packets[entry.indices[0]].timestamp,
            details: {
              uniquePortCount: entry.ports.size,
              portsScanned: sortedPorts,
              threshold: THRESHOLD_PORT_SCAN
            }
          });
        }
      }
    }

    // ═══════════════════════════════════════════════
    // Rule 2 — SYN Flood Detection (critical)
    // ═══════════════════════════════════════════════

    /**
     * Counts SYN packets (SYN=1, ACK=0) per (srcIP→dstIP) and compares
     * with SYN-ACK responses in the reverse direction.  If the unanswered
     * SYN count ≥ threshold, raise a critical alert.
     */
    _detectSynFlood(packets) {
      // "srcIP||dstIP" → { synCount, indices }
      const synMap = new Map();
      // "srcIP||dstIP" → synAckCount  (note: key is from the *responder's* perspective)
      const synAckMap = new Map();

      packets.forEach((pkt, idx) => {
        if (!pkt.srcIP || !pkt.dstIP) return;

        const proto = (pkt.protocol || '').toUpperCase();
        const tcpLayer = getLayer(pkt, 'TCP');
        const isTCP = proto === 'TCP' || tcpLayer !== null;
        if (!isTCP) return;

        let isSynAck = false;
        let isSyn = false;
        if (tcpLayer && tcpLayer.fields && tcpLayer.fields.flags) {
          const f = tcpLayer.fields.flags;
          isSynAck = !!(f.SYN && f.ACK);
          isSyn = !!(f.SYN && !f.ACK);
        } else {
          const info = (pkt.info || '') + ' ' + (pkt.summary || '');
          const infoUpper = info.toUpperCase();
          isSynAck = /SYN.?ACK|SYN,\s*ACK|\bSA\b/.test(infoUpper);
          isSyn = !isSynAck && /\bSYN\b|\[S\]/.test(infoUpper);
        }

        if (isSyn) {
          const key = mapKey(pkt.srcIP, pkt.dstIP);
          if (!synMap.has(key)) {
            synMap.set(key, { srcIP: pkt.srcIP, dstIP: pkt.dstIP, count: 0, indices: [] });
          }
          const entry = synMap.get(key);
          entry.count += 1;
          entry.indices.push(idx);
        }

        if (isSynAck) {
          // SYN-ACK travels from dstIP back to srcIP — key reversed
          const reverseKey = mapKey(pkt.dstIP, pkt.srcIP);
          synAckMap.set(reverseKey, (synAckMap.get(reverseKey) || 0) + 1);
        }
      });

      for (const [key, entry] of synMap) {
        const ackCount = synAckMap.get(key) || 0;
        const unanswered = entry.count - ackCount;

        if (unanswered >= THRESHOLD_SYN_FLOOD) {
          this._pushAlert({
            severity: 'critical',
            title: 'SYN Flood Attack Detected',
            description:
              `Source ${entry.srcIP} sent ${entry.count} SYN packets to ${entry.dstIP} ` +
              `with only ${ackCount} SYN-ACK responses (${unanswered} unanswered). ` +
              `This is indicative of a SYN flood denial-of-service attack.`,
            category: 'DoS',
            affectedIPs: [entry.srcIP, entry.dstIP],
            packetIndices: entry.indices,
            timestamp: packets[entry.indices[0]].timestamp,
            details: {
              synCount: entry.count,
              synAckCount: ackCount,
              unansweredSyns: unanswered,
              threshold: THRESHOLD_SYN_FLOOD
            }
          });
        }
      }
    }

    // ═══════════════════════════════════════════════
    // Rule 3 — DNS Tunneling Detection (high)
    // ═══════════════════════════════════════════════

    /**
     * Checks for:
     *   a) DNS query names longer than THRESHOLD_DNS_NAME_LENGTH characters
     *   b) High Shannon entropy in query names (encoded data)
     *   c) > THRESHOLD_DNS_QUERY_COUNT DNS queries from a single source
     */
    _detectDnsTunneling(packets) {
      // Track per-source DNS query volumes
      // srcIP → { count, indices }
      const dnsCountMap = new Map();

      // Track individual suspicious queries (long names / high entropy)
      const suspiciousQueries = []; // { idx, srcIP, dstIP, queryName, reason }

      packets.forEach((pkt, idx) => {
        const proto = (pkt.protocol || '').toUpperCase();
        const isDNS =
          proto === 'DNS' ||
          hasLayer(pkt, 'DNS') ||
          toPort(pkt.dstPort) === 53 ||
          toPort(pkt.srcPort) === 53;

        if (!isDNS) return;

        // Accumulate per-source count
        if (pkt.srcIP) {
          if (!dnsCountMap.has(pkt.srcIP)) {
            dnsCountMap.set(pkt.srcIP, { count: 0, indices: [] });
          }
          const entry = dnsCountMap.get(pkt.srcIP);
          entry.count += 1;
          entry.indices.push(idx);
        }

        // Extract query name from info / summary fields
        const infoStr = (pkt.info || '') + ' ' + (pkt.summary || '');
        // Common Wireshark-style format: "Standard query 0x1234 A long.sub.domain.example.com"
        const queryMatch = infoStr.match(/(?:query|QUERY)[^A-Za-z0-9]*(?:0x[0-9a-fA-F]+\s+)?(?:[A-Z]+\s+)?([A-Za-z0-9][A-Za-z0-9\-\.]+)/i);
        const queryName = queryMatch ? queryMatch[1] : null;

        if (queryName) {
          // Check for unusually long query names
          if (queryName.length > THRESHOLD_DNS_NAME_LENGTH) {
            suspiciousQueries.push({
              idx, srcIP: pkt.srcIP, dstIP: pkt.dstIP, queryName,
              reason: `Query name length (${queryName.length} chars) exceeds threshold of ${THRESHOLD_DNS_NAME_LENGTH}`
            });
          }

          // Check for high entropy (potential base32/64 encoding)
          const entropy = shannonEntropy(queryName.replace(/\./g, ''));
          if (entropy > THRESHOLD_DNS_ENTROPY) {
            suspiciousQueries.push({
              idx, srcIP: pkt.srcIP, dstIP: pkt.dstIP, queryName,
              reason: `High entropy (${entropy.toFixed(2)} bits/char) suggests encoded payload`
            });
          }
        }
      });

      // Alert: individual suspicious DNS queries (long name or high entropy)
      if (suspiciousQueries.length > 0) {
        const affectedIPs = new Set();
        const indices = [];
        for (const q of suspiciousQueries) {
          if (q.srcIP) affectedIPs.add(q.srcIP);
          if (q.dstIP) affectedIPs.add(q.dstIP);
          indices.push(q.idx);
        }

        this._pushAlert({
          severity: 'high',
          title: 'Possible DNS Tunneling — Suspicious Queries',
          description:
            `${suspiciousQueries.length} DNS queries with unusually long names or ` +
            `high-entropy labels were detected. This may indicate data being exfiltrated ` +
            `or commands being tunnelled over DNS.`,
          category: 'Tunneling',
          affectedIPs: Array.from(affectedIPs),
          packetIndices: indices,
          timestamp: packets[indices[0]].timestamp,
          details: {
            suspiciousQueryCount: suspiciousQueries.length,
            samples: suspiciousQueries.slice(0, 10).map(q => ({
              queryName: q.queryName,
              reason: q.reason
            })),
            nameLengthThreshold: THRESHOLD_DNS_NAME_LENGTH,
            entropyThreshold: THRESHOLD_DNS_ENTROPY
          }
        });
      }

      // Alert: excessive DNS query volume from a single source
      for (const [srcIP, entry] of dnsCountMap) {
        if (entry.count >= THRESHOLD_DNS_QUERY_COUNT) {
          this._pushAlert({
            severity: 'high',
            title: 'Possible DNS Tunneling — High Query Volume',
            description:
              `Source ${srcIP} issued ${entry.count} DNS queries in this capture, ` +
              `exceeding the threshold of ${THRESHOLD_DNS_QUERY_COUNT}. A high volume of ` +
              `DNS requests may indicate DNS tunneling for data exfiltration or C2 communication.`,
            category: 'Tunneling',
            affectedIPs: [srcIP],
            packetIndices: entry.indices,
            timestamp: packets[entry.indices[0]].timestamp,
            details: {
              queryCount: entry.count,
              threshold: THRESHOLD_DNS_QUERY_COUNT
            }
          });
        }
      }
    }

    // ═══════════════════════════════════════════════
    // Rule 4 — Suspicious Port Activity (high)
    // ═══════════════════════════════════════════════

    /**
     * Flags any traffic to or from ports known to be associated with
     * malware, backdoors, or C2 infrastructure.
     */
    _detectSuspiciousPorts(packets) {
      // port → { indices, ips }
      const portHits = new Map();

      packets.forEach((pkt, idx) => {
        const src = toPort(pkt.srcPort);
        const dst = toPort(pkt.dstPort);

        const flagged = [];
        if (src !== null && SUSPICIOUS_PORTS.has(src)) flagged.push(src);
        if (dst !== null && SUSPICIOUS_PORTS.has(dst)) flagged.push(dst);

        for (const port of flagged) {
          if (!portHits.has(port)) {
            portHits.set(port, { indices: [], ips: new Set() });
          }
          const entry = portHits.get(port);
          entry.indices.push(idx);
          if (pkt.srcIP) entry.ips.add(pkt.srcIP);
          if (pkt.dstIP) entry.ips.add(pkt.dstIP);
        }
      });

      for (const [port, entry] of portHits) {
        this._pushAlert({
          severity: 'high',
          title: `Suspicious Port Activity — Port ${port}`,
          description:
            `${entry.indices.length} packet(s) observed on port ${port}, which is ` +
            `commonly associated with malicious tooling or backdoor software. ` +
            `Verify whether this traffic is legitimate.`,
          category: 'Suspicious Port',
          affectedIPs: Array.from(entry.ips),
          packetIndices: entry.indices,
          timestamp: packets[entry.indices[0]].timestamp,
          details: {
            port,
            packetCount: entry.indices.length
          }
        });
      }
    }

    // ═══════════════════════════════════════════════
    // Rule 5 — ARP Spoofing Detection (critical)
    // ═══════════════════════════════════════════════

    /**
     * Tracks IP → MAC associations from ARP reply packets.  If the same IP
     * is advertised with more than one MAC address, this likely indicates
     * an ARP spoofing / poisoning attack.
     */
    _detectArpSpoofing(packets) {
      // ip → { macs: Set<string>, indices: number[] }
      const arpMap = new Map();

      packets.forEach((pkt, idx) => {
        const proto = (pkt.protocol || '').toUpperCase();
        const isARP =
          proto === 'ARP' ||
          hasLayer(pkt, 'ARP');

        if (!isARP) return;

        const info = (pkt.info || '') + ' ' + (pkt.summary || '');
        const infoUpper = info.toUpperCase();

        // We only care about ARP replies (opcode 2 / "is-at")
        const isReply = /REPLY|IS[\s\-]?AT|OPCODE\s*[:=]?\s*2/i.test(infoUpper);
        if (!isReply) return;

        // Extract sender IP and MAC.  Common formats in info fields:
        //   "192.168.1.1 is at aa:bb:cc:dd:ee:ff"
        const mapping = info.match(
          /(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+is[\s\-]?at\s+([0-9a-fA-F:.\-]{11,17})/i
        );

        let senderIP, senderMAC;
        if (mapping) {
          senderIP  = mapping[1];
          senderMAC = mapping[2].toLowerCase();
        } else {
          // Fallback: use srcIP and try to extract a MAC from info
          senderIP = pkt.srcIP;
          const macMatch = info.match(/([0-9a-fA-F]{2}(?:[:\-])[0-9a-fA-F]{2}(?:[:\-])[0-9a-fA-F]{2}(?:[:\-])[0-9a-fA-F]{2}(?:[:\-])[0-9a-fA-F]{2}(?:[:\-])[0-9a-fA-F]{2})/);
          senderMAC = macMatch ? macMatch[1].toLowerCase() : null;
        }

        if (!senderIP || !senderMAC) return;

        if (!arpMap.has(senderIP)) {
          arpMap.set(senderIP, { macs: new Set(), indices: [] });
        }
        const entry = arpMap.get(senderIP);
        entry.macs.add(senderMAC);
        entry.indices.push(idx);
      });

      for (const [ip, entry] of arpMap) {
        if (entry.macs.size > 1) {
          this._pushAlert({
            severity: 'critical',
            title: 'ARP Spoofing Detected',
            description:
              `IP address ${ip} has been associated with ${entry.macs.size} different ` +
              `MAC addresses in ARP replies: ${Array.from(entry.macs).join(', ')}. ` +
              `This strongly suggests an ARP spoofing or poisoning attack is in progress.`,
            category: 'Spoofing',
            affectedIPs: [ip],
            packetIndices: entry.indices,
            timestamp: packets[entry.indices[0]].timestamp,
            details: {
              ipAddress: ip,
              macAddresses: Array.from(entry.macs),
              replyCount: entry.indices.length
            }
          });
        }
      }
    }

    // ═══════════════════════════════════════════════
    // Rule 6 — Brute Force Detection (high)
    // ═══════════════════════════════════════════════

    /**
     * Flags a source IP that makes ≥ THRESHOLD_BRUTE_FORCE connections
     * to authentication-related ports on the same target.
     */
    _detectBruteForce(packets) {
      // "srcIP||dstIP||dstPort" → { count, indices }
      const bfMap = new Map();

      packets.forEach((pkt, idx) => {
        const dstPort = toPort(pkt.dstPort);
        if (dstPort === null || !BRUTE_FORCE_PORTS.has(dstPort)) return;
        if (!pkt.srcIP || !pkt.dstIP) return;

        // For TCP, only count new connection attempts (SYN without ACK)
        // so normal established sessions don't trigger false positives.
        const tcpLayer = getLayer(pkt, 'TCP');
        if (tcpLayer && tcpLayer.fields && tcpLayer.fields.flags) {
          const f = tcpLayer.fields.flags;
          if (!f.SYN || f.ACK) return;
        }

        const key = mapKey(pkt.srcIP, pkt.dstIP, String(dstPort));
        if (!bfMap.has(key)) {
          bfMap.set(key, {
            srcIP: pkt.srcIP, dstIP: pkt.dstIP, dstPort, count: 0, indices: []
          });
        }
        const entry = bfMap.get(key);
        entry.count += 1;
        entry.indices.push(idx);
      });

      for (const [, entry] of bfMap) {
        if (entry.count >= THRESHOLD_BRUTE_FORCE) {
          const serviceName = BRUTE_FORCE_PORT_NAMES[entry.dstPort] || `port ${entry.dstPort}`;
          this._pushAlert({
            severity: 'high',
            title: `Brute Force Attempt — ${serviceName}`,
            description:
              `Source ${entry.srcIP} made ${entry.count} connections to ` +
              `${entry.dstIP}:${entry.dstPort} (${serviceName}), exceeding the ` +
              `threshold of ${THRESHOLD_BRUTE_FORCE}. This pattern is consistent ` +
              `with a credential brute-force attack.`,
            category: 'Brute Force',
            affectedIPs: [entry.srcIP, entry.dstIP],
            packetIndices: entry.indices,
            timestamp: packets[entry.indices[0]].timestamp,
            details: {
              service: serviceName,
              port: entry.dstPort,
              connectionCount: entry.count,
              threshold: THRESHOLD_BRUTE_FORCE
            }
          });
        }
      }
    }

    // ═══════════════════════════════════════════════
    // Rule 7 — Data Exfiltration Detection (medium)
    // ═══════════════════════════════════════════════

    /**
     * Tracks cumulative bytes sent by each source IP to non-RFC 1918
     * (external) destinations.  Flags sources exceeding THRESHOLD_EXFIL_BYTES.
     */
    _detectDataExfiltration(packets) {
      // srcIP → { totalBytes, externalDsts: Set, indices }
      const exfilMap = new Map();

      packets.forEach((pkt, idx) => {
        if (!pkt.srcIP || !pkt.dstIP) return;

        // Only count traffic going to external (non-private) IPs
        if (isPrivateIP(pkt.dstIP)) return;

        const len = Number(pkt.length) || 0;
        if (len === 0) return;

        if (!exfilMap.has(pkt.srcIP)) {
          exfilMap.set(pkt.srcIP, { totalBytes: 0, externalDsts: new Set(), indices: [] });
        }
        const entry = exfilMap.get(pkt.srcIP);
        entry.totalBytes += len;
        entry.externalDsts.add(pkt.dstIP);
        entry.indices.push(idx);
      });

      for (const [srcIP, entry] of exfilMap) {
        if (entry.totalBytes >= THRESHOLD_EXFIL_BYTES) {
          const megabytes = (entry.totalBytes / (1024 * 1024)).toFixed(2);
          this._pushAlert({
            severity: 'medium',
            title: 'Potential Data Exfiltration',
            description:
              `Source ${srcIP} has sent ${megabytes} MB of data to ` +
              `${entry.externalDsts.size} external IP(s). This exceeds the ` +
              `${(THRESHOLD_EXFIL_BYTES / (1024 * 1024)).toFixed(0)} MB threshold ` +
              `and may indicate data exfiltration.`,
            category: 'Exfiltration',
            affectedIPs: [srcIP, ...Array.from(entry.externalDsts)],
            packetIndices: entry.indices,
            timestamp: packets[entry.indices[0]].timestamp,
            details: {
              totalBytesSent: entry.totalBytes,
              totalMB: parseFloat(megabytes),
              externalDestinations: Array.from(entry.externalDsts),
              threshold: THRESHOLD_EXFIL_BYTES
            }
          });
        }
      }
    }

    // ═══════════════════════════════════════════════
    // Rule 8 — ICMP Tunneling Detection (medium)
    // ═══════════════════════════════════════════════

    /**
     * Flags ICMP packets with oversized payloads (potential covert channel)
     * and sources generating an unusually high volume of ICMP traffic.
     */
    _detectIcmpTunneling(packets) {
      // Track per-source ICMP volumes
      // srcIP → { count, indices }
      const icmpCountMap = new Map();

      // Track oversized ICMP packets
      const oversizedPackets = []; // { idx, srcIP, dstIP, length }

      packets.forEach((pkt, idx) => {
        const proto = (pkt.protocol || '').toUpperCase();
        const isICMP =
          proto === 'ICMP' || proto === 'ICMPV6' ||
          hasLayer(pkt, 'ICMP');

        if (!isICMP) return;

        // Per-source volume tracking
        if (pkt.srcIP) {
          if (!icmpCountMap.has(pkt.srcIP)) {
            icmpCountMap.set(pkt.srcIP, { count: 0, indices: [] });
          }
          const entry = icmpCountMap.get(pkt.srcIP);
          entry.count += 1;
          entry.indices.push(idx);
        }

        // Oversized payload check
        // Subtract link header (default 14B Ethernet) + IP (20B) + ICMP (8B)
        const pktLength = Number(pkt.length) || 0;
        const linkLen = (pkt._linkHeaderLen !== undefined) ? pkt._linkHeaderLen : 14;
        const estimatedPayload = Math.max(0, pktLength - (linkLen + 28));
        if (estimatedPayload > THRESHOLD_ICMP_PAYLOAD) {
          oversizedPackets.push({
            idx, srcIP: pkt.srcIP, dstIP: pkt.dstIP,
            length: pktLength, estimatedPayload
          });
        }
      });

      // Alert: oversized ICMP payloads
      if (oversizedPackets.length > 0) {
        const affectedIPs = new Set();
        const indices = [];
        for (const op of oversizedPackets) {
          if (op.srcIP) affectedIPs.add(op.srcIP);
          if (op.dstIP) affectedIPs.add(op.dstIP);
          indices.push(op.idx);
        }

        this._pushAlert({
          severity: 'medium',
          title: 'Possible ICMP Tunneling — Oversized Payloads',
          description:
            `${oversizedPackets.length} ICMP packet(s) with payload sizes exceeding ` +
            `${THRESHOLD_ICMP_PAYLOAD} bytes were detected. Oversized ICMP payloads ` +
            `are a common indicator of covert data tunneling over ICMP.`,
          category: 'Tunneling',
          affectedIPs: Array.from(affectedIPs),
          packetIndices: indices,
          timestamp: packets[indices[0]].timestamp,
          details: {
            oversizedCount: oversizedPackets.length,
            payloadThreshold: THRESHOLD_ICMP_PAYLOAD,
            samples: oversizedPackets.slice(0, 10).map(op => ({
              packetIndex: op.idx,
              srcIP: op.srcIP,
              dstIP: op.dstIP,
              totalLength: op.length,
              estimatedPayload: op.estimatedPayload
            }))
          }
        });
      }

      // Alert: high ICMP volume from a single source
      for (const [srcIP, entry] of icmpCountMap) {
        if (entry.count >= THRESHOLD_ICMP_COUNT) {
          this._pushAlert({
            severity: 'medium',
            title: 'Possible ICMP Tunneling — High Volume',
            description:
              `Source ${srcIP} sent ${entry.count} ICMP packets, exceeding the ` +
              `threshold of ${THRESHOLD_ICMP_COUNT}. Excessive ICMP traffic may ` +
              `indicate a covert communication channel or denial-of-service activity.`,
            category: 'Tunneling',
            affectedIPs: [srcIP],
            packetIndices: entry.indices,
            timestamp: packets[entry.indices[0]].timestamp,
            details: {
              icmpPacketCount: entry.count,
              threshold: THRESHOLD_ICMP_COUNT
            }
          });
        }
      }
    }

    // ═══════════════════════════════════════════════
    // Rule 9 — Cleartext Credentials Detection (high)
    // ═══════════════════════════════════════════════

    /**
     * Scans packet info/summary fields for indicators of credentials
     * transmitted in the clear:
     *   • HTTP Basic Authentication headers
     *   • FTP USER / PASS commands
     *   • Telnet login patterns
     */
    _detectCleartextCredentials(packets, rawPackets = []) {
      // Patterns we search for (case-insensitive)
      const patterns = [
        {
          regex: /Authorization:\s*Basic\s+[A-Za-z0-9+/=]+/i,
          label: 'HTTP Basic Authentication',
          service: 'HTTP'
        },
        {
          regex: /\bUSER\s+\S+/i,
          label: 'FTP/Telnet USER command',
          service: 'FTP/Telnet',
          // Only flag if on FTP (21) or Telnet (23) port
          portFilter: [21, 23]
        },
        {
          regex: /\bPASS\s+\S+/i,
          label: 'FTP/Telnet PASS command',
          service: 'FTP/Telnet',
          portFilter: [21, 23]
        },
        {
          regex: /login:\s*\S+/i,
          label: 'Telnet login prompt with input',
          service: 'Telnet',
          portFilter: [23]
        },
        {
          regex: /password:\s*\S+/i,
          label: 'Telnet password prompt with input',
          service: 'Telnet',
          portFilter: [23]
        }
      ];

      const hits = []; // { idx, srcIP, dstIP, matchLabel, matchedText }

      packets.forEach((pkt, idx) => {
        // Check HTTP layer headers directly if decoded
        const httpLayer = getLayer(pkt, 'HTTP');
        if (httpLayer && httpLayer.fields && httpLayer.fields.headers) {
          for (const [hk, hv] of Object.entries(httpLayer.fields.headers)) {
            if (hk.toLowerCase() === 'authorization' && /^Basic\s+/i.test(hv)) {
              hits.push({
                idx,
                srcIP: pkt.srcIP,
                dstIP: pkt.dstIP,
                matchLabel: 'HTTP Basic Authentication',
                service: 'HTTP',
                matchedText: `${hk}: ${hv}`
              });
            }
          }
        }

        // Combine info/summary with raw TCP payload text for FTP/Telnet/HTTP
        const payloadText = extractTcpPayloadText(pkt, rawPackets[idx]);
        const searchStr = (pkt.info || '') + '\n' + (pkt.summary || '') + '\n' + payloadText;
        if (!searchStr.trim()) return;

        const srcPort = toPort(pkt.srcPort);
        const dstPort = toPort(pkt.dstPort);

        for (const pat of patterns) {
          // Skip HTTP Basic if already matched via HTTP layer above
          if (pat.service === 'HTTP' && httpLayer) continue;

          // If a port filter is defined, at least one of src/dst must match
          if (pat.portFilter) {
            const portMatch = pat.portFilter.some(
              p => p === srcPort || p === dstPort
            );
            if (!portMatch) continue;
          }

          const match = searchStr.match(pat.regex);
          if (match) {
            hits.push({
              idx,
              srcIP: pkt.srcIP,
              dstIP: pkt.dstIP,
              matchLabel: pat.label,
              service: pat.service,
              matchedText: match[0]
            });
          }
        }
      });

      if (hits.length > 0) {
        const affectedIPs = new Set();
        const indices = [];
        for (const h of hits) {
          if (h.srcIP) affectedIPs.add(h.srcIP);
          if (h.dstIP) affectedIPs.add(h.dstIP);
          indices.push(h.idx);
        }

        this._pushAlert({
          severity: 'high',
          title: 'Cleartext Credentials Detected',
          description:
            `${hits.length} packet(s) contain credentials or authentication tokens ` +
            `transmitted in cleartext. This exposes usernames and passwords to anyone ` +
            `able to capture network traffic.`,
          category: 'Anomaly',
          affectedIPs: Array.from(affectedIPs),
          packetIndices: indices,
          timestamp: packets[indices[0]].timestamp,
          details: {
            matchCount: hits.length,
            matches: hits.slice(0, 20).map(h => ({
              packetIndex: h.idx,
              service: h.service,
              type: h.matchLabel,
              // Redact the actual credential value for safety in logs
              snippet: h.matchedText.length > 40
                ? h.matchedText.substring(0, 40) + '…'
                : h.matchedText
            }))
          }
        });
      }
    }
  }

  // ──────────────────────────────────────────────
  // Export to global scope
  // ──────────────────────────────────────────────
  window.ThreatDetector = ThreatDetector;
})();
