/**
 * ProtocolDecoder — client-side network packet decoder.
 *
 * Decodes raw packet bytes (Uint8Array) into structured protocol layers
 * similar to Wireshark's dissection model.  Supports Ethernet, ARP, IPv4,
 * TCP, UDP, ICMP, DNS, and basic HTTP detection.
 *
 * Usage:
 *   const decoder = new ProtocolDecoder();
 *   const result  = decoder.decode(uint8ArrayPacket);
 *
 * Exported via `window.ProtocolDecoder`.
 */

(function () {
  'use strict';

  // ──────────────────────────────────────────────
  // Lookup tables
  // ──────────────────────────────────────────────

  /** Well-known EtherType values. */
  const ETHER_TYPES = {
    0x0800: 'IPv4',
    0x0806: 'ARP',
    0x86dd: 'IPv6',
  };

  /** IP protocol numbers → human-readable names. */
  const IP_PROTOCOLS = {
    1: 'ICMP',
    6: 'TCP',
    17: 'UDP',
  };

  /** ICMP type numbers → descriptions. */
  const ICMP_TYPES = {
    0: 'Echo Reply',
    3: 'Destination Unreachable',
    8: 'Echo Request',
    11: 'Time Exceeded',
  };

  /** DNS record type numbers → names. */
  const DNS_TYPES = {
    1: 'A',
    2: 'NS',
    5: 'CNAME',
    15: 'MX',
    16: 'TXT',
    28: 'AAAA',
  };

  /** HTTP methods used for request-line detection. */
  const HTTP_METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'PATCH'];

  // ──────────────────────────────────────────────
  // Utility helpers
  // ──────────────────────────────────────────────

  /**
   * Format six bytes as a MAC address string (XX:XX:XX:XX:XX:XX).
   * @param {Uint8Array} buf  Source buffer.
   * @param {number}     off  Offset of the first byte.
   * @returns {string}
   */
  function formatMAC(buf, off) {
    const parts = [];
    for (let i = 0; i < 6; i++) {
      parts.push(buf[off + i].toString(16).toUpperCase().padStart(2, '0'));
    }
    return parts.join(':');
  }

  /**
   * Format four bytes as a dotted-decimal IPv4 address.
   * @param {Uint8Array} buf
   * @param {number}     off
   * @returns {string}
   */
  function formatIPv4(buf, off) {
    return `${buf[off]}.${buf[off + 1]}.${buf[off + 2]}.${buf[off + 3]}`;
  }

  /**
   * Read a big-endian 16-bit unsigned integer from the buffer.
   * @param {Uint8Array} buf
   * @param {number}     off
   * @returns {number}
   */
  function readU16(buf, off) {
    return (buf[off] << 8) | buf[off + 1];
  }

  /**
   * Read a big-endian 32-bit unsigned integer from the buffer.
   * Uses unsigned right-shift to stay in the positive range.
   * @param {Uint8Array} buf
   * @param {number}     off
   * @returns {number}
   */
  function readU32(buf, off) {
    return ((buf[off] << 24) | (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3]) >>> 0;
  }

  /**
   * Attempt to decode a UTF-8 string from the given byte range.
   * Returns an empty string on failure.
   * @param {Uint8Array} buf
   * @param {number}     off
   * @param {number}     len
   * @returns {string}
   */
  function safeUTF8(buf, off, len) {
    try {
      return new TextDecoder('utf-8', { fatal: false }).decode(buf.slice(off, off + len));
    } catch (_) {
      return '';
    }
  }

  /**
   * Format a 16-bit value as a hex string with 0x prefix.
   * @param {number} val
   * @returns {string}
   */
  function hex16(val) {
    return '0x' + val.toString(16).padStart(4, '0');
  }

  // ──────────────────────────────────────────────
  // ProtocolDecoder class
  // ──────────────────────────────────────────────

  class ProtocolDecoder {
    /**
     * Decode a raw packet from a Uint8Array.
     *
     * @param {Uint8Array} packetData  Raw packet bytes.
     * @param {number}     [linkType=1] PCAP link-layer type (1=Ethernet, 101=Raw IP, 0=Loopback, 113=Linux SLL).
     * @returns {object}  Structured decode result.
     */
    decode(packetData, linkType = 1) {
      // Initialise the result object with safe defaults.
      const result = {
        layers: [],
        summary: '',
        protocol: '',
        srcIP: null,
        dstIP: null,
        srcPort: null,
        dstPort: null,
        length: packetData.length,
        info: '',
        _linkHeaderLen: 0,
      };

      try {
        switch (linkType) {
          case 101: // Raw IP
            this._decodeRawIP(packetData, 0, result);
            break;
          case 0: // BSD Loopback / Null
            this._decodeLoopback(packetData, 0, result);
            break;
          case 113: // Linux Cooked Capture (SLL)
            this._decodeLinuxSLL(packetData, 0, result);
            break;
          case 1: // Ethernet II (default)
          default:
            this._decodeEthernet(packetData, 0, result);
            break;
        }
      } catch (err) {
        // Gracefully attach whatever we managed to parse.
        result.summary = result.summary || 'Malformed packet';
        result.info = result.info || `Decode error: ${err.message}`;
      }

      // If no higher-level protocol was set, fall back to the last layer name.
      if (!result.protocol && result.layers.length > 0) {
        result.protocol = result.layers[result.layers.length - 1].name;
      }

      // Build a one-line summary when one hasn't been set by a sub-decoder.
      if (!result.summary) {
        result.summary = this._buildDefaultSummary(result);
      }

      return result;
    }

    // ────────────────────────────────────────────
    // Ethernet
    // ────────────────────────────────────────────

    /**
     * Parse the 14-byte Ethernet II header.
     * @param {Uint8Array} buf     Packet buffer.
     * @param {number}     offset  Start offset (normally 0).
     * @param {object}     result  Accumulator.
     */
    _decodeEthernet(buf, offset, result) {
      if (buf.length < offset + 14) {
        throw new Error('Packet too short for Ethernet header');
      }

      const dstMac = formatMAC(buf, offset);
      const srcMac = formatMAC(buf, offset + 6);
      const etherType = readU16(buf, offset + 12);
      const etherTypeName = ETHER_TYPES[etherType] || `Unknown (${hex16(etherType)})`;

      result.layers.push({
        name: 'Ethernet',
        fields: { srcMac, dstMac, etherType: hex16(etherType), etherTypeName },
      });

      // Use MAC addresses as src/dst until an IP layer overrides them.
      result.srcIP = srcMac;
      result.dstIP = dstMac;

      result._linkHeaderLen = 14;
      const nextOffset = offset + 14;

      // Dispatch to the appropriate network-layer decoder.
      switch (etherType) {
        case 0x0800:
          this._decodeIPv4(buf, nextOffset, result);
          break;
        case 0x0806:
          this._decodeARP(buf, nextOffset, result);
          break;
        case 0x86dd:
          // IPv6 is acknowledged but not fully decoded in this version.
          result.protocol = 'IPv6';
          result.summary = `IPv6 ${srcMac} → ${dstMac}`;
          result.info = 'IPv6 packet (detailed decode not implemented)';
          break;
        default:
          result.protocol = 'Ethernet';
          result.summary = `${srcMac} → ${dstMac} [EtherType ${hex16(etherType)}]`;
          result.info = `Unknown EtherType ${hex16(etherType)}`;
          break;
      }
    }

    /**
     * Parse Raw IP (linkType = 101).
     */
    _decodeRawIP(buf, offset, result) {
      if (buf.length < offset + 1) {
        throw new Error('Packet too short for Raw IP');
      }
      result._linkHeaderLen = 0;
      const version = (buf[offset] >> 4) & 0x0f;
      if (version === 4) {
        this._decodeIPv4(buf, offset, result);
      } else if (version === 6) {
        result.protocol = 'IPv6';
        result.summary = 'IPv6 packet';
        result.info = 'IPv6 packet (detailed decode not implemented)';
      } else {
        throw new Error(`Unsupported IP version ${version}`);
      }
    }

    /**
     * Parse BSD Loopback / Null (linkType = 0, 4-byte AF header).
     */
    _decodeLoopback(buf, offset, result) {
      if (buf.length < offset + 4) {
        throw new Error('Packet too short for Loopback header');
      }
      result._linkHeaderLen = 4;
      const afLE = buf[offset] | (buf[offset + 1] << 8) | (buf[offset + 2] << 16) | (buf[offset + 3] << 24);
      const afBE = readU32(buf, offset);
      if (afLE === 2 || afBE === 2) {
        this._decodeIPv4(buf, offset + 4, result);
      } else {
        result.protocol = 'IPv6';
        result.summary = 'Loopback non-IPv4 packet';
        result.info = 'Loopback packet (non-IPv4)';
      }
    }

    /**
     * Parse Linux Cooked Capture SLL (linkType = 113, 16-byte header).
     */
    _decodeLinuxSLL(buf, offset, result) {
      if (buf.length < offset + 16) {
        throw new Error('Packet too short for Linux SLL header');
      }
      result._linkHeaderLen = 16;
      const etherType = readU16(buf, offset + 14);
      const etherTypeName = ETHER_TYPES[etherType] || `Unknown (${hex16(etherType)})`;
      result.layers.push({
        name: 'Linux SLL',
        fields: { etherType: hex16(etherType), etherTypeName },
      });
      const nextOffset = offset + 16;
      if (etherType === 0x0800) this._decodeIPv4(buf, nextOffset, result);
      else if (etherType === 0x0806) this._decodeARP(buf, nextOffset, result);
      else {
        result.protocol = etherTypeName;
        result.info = `Linux SLL EtherType ${hex16(etherType)}`;
      }
    }

    // ────────────────────────────────────────────
    // ARP
    // ────────────────────────────────────────────

    /**
     * Parse a 28-byte ARP message (hardware type = Ethernet, protocol = IPv4).
     * @param {Uint8Array} buf
     * @param {number}     offset  First byte after Ethernet header.
     * @param {object}     result
     */
    _decodeARP(buf, offset, result) {
      if (buf.length < offset + 28) {
        throw new Error('Packet too short for ARP');
      }

      const hardwareType = readU16(buf, offset);
      const protocolType = readU16(buf, offset + 2);
      const hwAddrLen = buf[offset + 4];
      const protoAddrLen = buf[offset + 5];
      const operation = readU16(buf, offset + 6);
      const operationName = operation === 1 ? 'Request' : operation === 2 ? 'Reply' : `Unknown (${operation})`;

      const senderMAC = formatMAC(buf, offset + 8);
      const senderIP = formatIPv4(buf, offset + 14);
      const targetMAC = formatMAC(buf, offset + 18);
      const targetIP = formatIPv4(buf, offset + 24);

      result.layers.push({
        name: 'ARP',
        fields: {
          hardwareType,
          protocolType: hex16(protocolType),
          hwAddrLen,
          protoAddrLen,
          operation,
          operationName,
          senderMAC,
          senderIP,
          targetMAC,
          targetIP,
        },
      });

      result.protocol = 'ARP';
      result.srcIP = senderIP;
      result.dstIP = targetIP;

      if (operation === 1) {
        result.summary = `ARP Request: Who has ${targetIP}? Tell ${senderIP}`;
        result.info = `ARP Request: Who has ${targetIP}? Tell ${senderIP} (${senderMAC})`;
      } else if (operation === 2) {
        result.summary = `ARP Reply: ${senderIP} is at ${senderMAC}`;
        result.info = `ARP Reply: ${senderIP} is at ${senderMAC} → ${targetIP} (${targetMAC})`;
      } else {
        result.summary = `ARP Operation ${operation}`;
        result.info = `ARP Operation ${operation}: ${senderIP} (${senderMAC}) → ${targetIP} (${targetMAC})`;
      }
    }

    // ────────────────────────────────────────────
    // IPv4
    // ────────────────────────────────────────────

    /**
     * Parse the IPv4 header (variable length, minimum 20 bytes).
     * @param {Uint8Array} buf
     * @param {number}     offset
     * @param {object}     result
     */
    _decodeIPv4(buf, offset, result) {
      if (buf.length < offset + 20) {
        throw new Error('Packet too short for IPv4 header');
      }

      const versionIHL = buf[offset];
      const version = (versionIHL >> 4) & 0x0f;
      const ihl = versionIHL & 0x0f; // in 32-bit words
      const headerLength = ihl * 4; // in bytes
      if (ihl < 5 || buf.length < offset + headerLength) {
        throw new Error('Invalid or truncated IPv4 header length');
      }

      const dscpEcn = buf[offset + 1];
      const dscp = (dscpEcn >> 2) & 0x3f;

      const totalLength = readU16(buf, offset + 2);
      const identification = readU16(buf, offset + 4);

      const flagsFrag = readU16(buf, offset + 6);
      const flags = (flagsFrag >> 13) & 0x07;
      const fragmentOffset = flagsFrag & 0x1fff;

      const ttl = buf[offset + 8];
      const protocol = buf[offset + 9];
      const protocolName = IP_PROTOCOLS[protocol] || `Unknown (${protocol})`;
      const headerChecksum = hex16(readU16(buf, offset + 10));
      const srcIP = formatIPv4(buf, offset + 12);
      const dstIP = formatIPv4(buf, offset + 16);

      result.layers.push({
        name: 'IPv4',
        fields: {
          version,
          headerLength,
          dscp,
          totalLength,
          identification,
          flags,
          fragmentOffset,
          ttl,
          protocol,
          protocolName,
          headerChecksum,
          srcIP,
          dstIP,
        },
      });

      result.srcIP = srcIP;
      result.dstIP = dstIP;

      const nextOffset = offset + headerLength;

      // Dispatch to the appropriate transport-layer decoder.
      switch (protocol) {
        case 1:
          this._decodeICMP(buf, nextOffset, result);
          break;
        case 6:
          this._decodeTCP(buf, nextOffset, result);
          break;
        case 17:
          this._decodeUDP(buf, nextOffset, result);
          break;
        default:
          result.protocol = protocolName;
          result.summary = `${srcIP} → ${dstIP} | ${protocolName}`;
          result.info = `IPv4 Protocol ${protocol} (${protocolName})`;
          break;
      }
    }

    // ────────────────────────────────────────────
    // ICMP
    // ────────────────────────────────────────────

    /**
     * Parse an ICMP message (minimum 8 bytes).
     * @param {Uint8Array} buf
     * @param {number}     offset
     * @param {object}     result
     */
    _decodeICMP(buf, offset, result) {
      if (buf.length < offset + 8) {
        throw new Error('Packet too short for ICMP header');
      }

      const type = buf[offset];
      const code = buf[offset + 1];
      const checksum = hex16(readU16(buf, offset + 2));
      const restOfHeader = readU32(buf, offset + 4);
      const typeName = ICMP_TYPES[type] || `Type ${type}`;

      // For Echo Request/Reply the rest-of-header contains identifier & sequence.
      let identifier = null;
      let sequence = null;
      if (type === 0 || type === 8) {
        identifier = readU16(buf, offset + 4);
        sequence = readU16(buf, offset + 6);
      }

      result.layers.push({
        name: 'ICMP',
        fields: {
          type,
          typeName,
          code,
          checksum,
          restOfHeader,
          identifier,
          sequence,
        },
      });

      result.protocol = 'ICMP';

      if (type === 0 || type === 8) {
        result.summary = `${result.srcIP} → ${result.dstIP} | ${typeName} id=${identifier} seq=${sequence}`;
        result.info = `${typeName} (type=${type}, code=${code}) id=${identifier} seq=${sequence}`;
      } else {
        result.summary = `${result.srcIP} → ${result.dstIP} | ICMP ${typeName}`;
        result.info = `ICMP ${typeName} (type=${type}, code=${code})`;
      }
    }

    // ────────────────────────────────────────────
    // TCP
    // ────────────────────────────────────────────

    /**
     * Parse a TCP segment (minimum 20 bytes header).
     * @param {Uint8Array} buf
     * @param {number}     offset
     * @param {object}     result
     */
    _decodeTCP(buf, offset, result) {
      if (buf.length < offset + 20) {
        throw new Error('Packet too short for TCP header');
      }

      const srcPort = readU16(buf, offset);
      const dstPort = readU16(buf, offset + 2);
      const sequenceNumber = readU32(buf, offset + 4);
      const ackNumber = readU32(buf, offset + 8);

      const dataOffsetFlags = readU16(buf, offset + 12);
      const dataOffset = ((dataOffsetFlags >> 12) & 0x0f) * 4; // header length in bytes
      const flagBits = dataOffsetFlags & 0x3f;

      // Decode individual flag bits.
      const flags = {
        URG: !!(flagBits & 0x20),
        ACK: !!(flagBits & 0x10),
        PSH: !!(flagBits & 0x08),
        RST: !!(flagBits & 0x04),
        SYN: !!(flagBits & 0x02),
        FIN: !!(flagBits & 0x01),
      };

      const windowSize = readU16(buf, offset + 14);
      const checksum = hex16(readU16(buf, offset + 16));
      const urgentPointer = readU16(buf, offset + 18);

      result.layers.push({
        name: 'TCP',
        fields: {
          srcPort,
          dstPort,
          sequenceNumber,
          ackNumber,
          dataOffset,
          flags,
          windowSize,
          checksum,
          urgentPointer,
        },
      });

      result.srcPort = srcPort;
      result.dstPort = dstPort;
      result.protocol = 'TCP';

      // Build a compact flags string (e.g. "[SYN, ACK]").
      const activeFlags = Object.entries(flags)
        .filter(([, v]) => v)
        .map(([k]) => k);
      const flagsStr = '[' + activeFlags.join(', ') + ']';

      result.summary = `${result.srcIP}:${srcPort} → ${result.dstIP}:${dstPort} | TCP ${flagsStr}`;
      result.info = `TCP ${srcPort} → ${dstPort} ${flagsStr} Seq=${sequenceNumber} Ack=${ackNumber} Win=${windowSize}`;

      // Determine payload start and length.
      const payloadOffset = offset + dataOffset;
      const payloadLen = buf.length - payloadOffset;

      // Try to detect HTTP on well-known ports if there is payload data.
      if (payloadLen > 0 && (srcPort === 80 || srcPort === 8080 || srcPort === 443 ||
                              dstPort === 80 || dstPort === 8080 || dstPort === 443)) {
        try {
          this._tryDecodeHTTP(buf, payloadOffset, payloadLen, result);
        } catch (_) {
          // Not HTTP — leave as TCP.
        }
      }
    }

    // ────────────────────────────────────────────
    // UDP
    // ────────────────────────────────────────────

    /**
     * Parse a UDP datagram (8-byte header).
     * @param {Uint8Array} buf
     * @param {number}     offset
     * @param {object}     result
     */
    _decodeUDP(buf, offset, result) {
      if (buf.length < offset + 8) {
        throw new Error('Packet too short for UDP header');
      }

      const srcPort = readU16(buf, offset);
      const dstPort = readU16(buf, offset + 2);
      const udpLength = readU16(buf, offset + 4);
      const checksum = hex16(readU16(buf, offset + 6));

      result.layers.push({
        name: 'UDP',
        fields: { srcPort, dstPort, length: udpLength, checksum },
      });

      result.srcPort = srcPort;
      result.dstPort = dstPort;
      result.protocol = 'UDP';
      result.summary = `${result.srcIP}:${srcPort} → ${result.dstIP}:${dstPort} | UDP Len=${udpLength}`;
      result.info = `UDP ${srcPort} → ${dstPort} Len=${udpLength}`;

      // If either port is 53, attempt DNS decoding.
      const payloadOffset = offset + 8;
      if ((srcPort === 53 || dstPort === 53) && buf.length > payloadOffset) {
        try {
          this._decodeDNS(buf, payloadOffset, result);
        } catch (_) {
          // Not valid DNS — leave as UDP.
        }
      }
    }

    // ────────────────────────────────────────────
    // DNS
    // ────────────────────────────────────────────

    /**
     * Parse a DNS message (header + question + answer sections).
     * @param {Uint8Array} buf
     * @param {number}     offset  Start of the DNS payload.
     * @param {object}     result
     */
    _decodeDNS(buf, offset, result) {
      if (buf.length < offset + 12) {
        throw new Error('Packet too short for DNS header');
      }

      // DNS message starts at `offset`; keep a reference for pointer resolution.
      const dnsStart = offset;

      const transactionID = hex16(readU16(buf, offset));
      const flagsRaw = readU16(buf, offset + 2);

      const qr = (flagsRaw >> 15) & 1; // 0=query, 1=response
      const opcode = (flagsRaw >> 11) & 0x0f;
      const aa = (flagsRaw >> 10) & 1;
      const tc = (flagsRaw >> 9) & 1;
      const rd = (flagsRaw >> 8) & 1;
      const ra = (flagsRaw >> 7) & 1;
      const rcode = flagsRaw & 0x0f;

      const qdCount = readU16(buf, offset + 4);
      const anCount = readU16(buf, offset + 6);
      const nsCount = readU16(buf, offset + 8);
      const arCount = readU16(buf, offset + 10);

      // Helper: read a DNS domain name with label-length encoding + pointer support.
      const readName = (pos) => {
        const labels = [];
        let currentPos = pos;
        let jumped = false;
        let returnPos = pos; // position after the name in the original stream
        let safetyCounter = 0; // guard against infinite pointer loops

        while (currentPos < buf.length && safetyCounter < 128) {
          safetyCounter++;
          const len = buf[currentPos];

          if (len === 0) {
            // End of name.
            if (!jumped) returnPos = currentPos + 1;
            break;
          }

          if ((len & 0xc0) === 0xc0) {
            // Pointer: next byte combined with lower 6 bits gives offset from dnsStart.
            if (currentPos + 1 >= buf.length) break;
            if (!jumped) returnPos = currentPos + 2;
            const pointerOffset = ((len & 0x3f) << 8) | buf[currentPos + 1];
            currentPos = dnsStart + pointerOffset;
            jumped = true;
            continue;
          }

          // Regular label.
          const label = safeUTF8(buf, currentPos + 1, len);
          labels.push(label);
          currentPos += 1 + len;
          if (!jumped) returnPos = currentPos;
        }

        return { name: labels.join('.') || '.', nextPos: returnPos };
      };

      // Parse Question section.
      let pos = offset + 12;
      const questions = [];

      for (let i = 0; i < qdCount && pos < buf.length; i++) {
        const { name: qname, nextPos } = readName(pos);
        pos = nextPos;
        if (pos + 4 > buf.length) break;
        const qtype = readU16(buf, pos);
        const qclass = readU16(buf, pos + 2);
        pos += 4;
        questions.push({
          name: qname,
          type: qtype,
          typeName: DNS_TYPES[qtype] || `TYPE${qtype}`,
          class: qclass,
        });
      }

      // Parse Answer (and Authority / Additional) resource records.
      const parseRRs = (count) => {
        const records = [];
        for (let i = 0; i < count && pos < buf.length; i++) {
          const { name: rrName, nextPos } = readName(pos);
          pos = nextPos;
          if (pos + 10 > buf.length) break;

          const rrType = readU16(buf, pos);
          const rrClass = readU16(buf, pos + 2);
          const rrTTL = readU32(buf, pos + 4);
          const rdLength = readU16(buf, pos + 8);
          pos += 10;

          let rdata = '';
          if (pos + rdLength > buf.length) break;

          switch (rrType) {
            case 1: // A record — 4 bytes → IPv4
              if (rdLength === 4) rdata = formatIPv4(buf, pos);
              break;
            case 28: // AAAA record — 16 bytes → IPv6
              if (rdLength === 16) {
                const parts = [];
                for (let j = 0; j < 16; j += 2) {
                  parts.push(readU16(buf, pos + j).toString(16));
                }
                rdata = parts.join(':');
              }
              break;
            case 5:  // CNAME
            case 2:  // NS
            case 15: // MX
              {
                let rdataStart = pos;
                if (rrType === 15) {
                  // MX has a 2-byte preference before the name.
                  const preference = readU16(buf, pos);
                  rdata = `${preference} `;
                  rdataStart += 2;
                }
                const { name: rdName } = readName(rdataStart);
                rdata += rdName;
              }
              break;
            case 16: // TXT
              {
                // TXT RR contains one or more <length><string> pairs.
                const txtParts = [];
                let txtOff = pos;
                const txtEnd = pos + rdLength;
                while (txtOff < txtEnd) {
                  const txtLen = buf[txtOff];
                  txtOff++;
                  txtParts.push(safeUTF8(buf, txtOff, txtLen));
                  txtOff += txtLen;
                }
                rdata = txtParts.join('');
              }
              break;
            default:
              // Hex dump for unknown types.
              rdata = Array.from(buf.slice(pos, pos + rdLength))
                .map((b) => b.toString(16).padStart(2, '0'))
                .join(' ');
              break;
          }

          pos += rdLength;

          records.push({
            name: rrName,
            type: rrType,
            typeName: DNS_TYPES[rrType] || `TYPE${rrType}`,
            class: rrClass,
            ttl: rrTTL,
            rdLength,
            rdata,
          });
        }
        return records;
      };

      const answers = parseRRs(anCount);
      const authorities = parseRRs(nsCount);
      const additionals = parseRRs(arCount);

      result.layers.push({
        name: 'DNS',
        fields: {
          transactionID,
          flags: hex16(flagsRaw),
          qr,
          opcode,
          aa,
          tc,
          rd,
          ra,
          rcode,
          qdCount,
          anCount,
          nsCount,
          arCount,
          questions,
          answers,
          authorities,
          additionals,
        },
      });

      result.protocol = 'DNS';

      // Build a Wireshark-style summary.
      const typeLabel = qr === 0 ? 'Query' : 'Response';
      const firstQ = questions.length > 0 ? questions[0] : null;
      const qStr = firstQ ? `${firstQ.typeName} ${firstQ.name}` : '';

      if (qr === 0) {
        result.summary = `DNS ${typeLabel}: ${qStr}`;
        result.info = `DNS Standard query ${transactionID} ${qStr}`;
      } else {
        const answerSnippet = answers.length > 0
          ? answers.map((a) => `${a.typeName} ${a.rdata}`).join(', ')
          : 'No answers';
        result.summary = `DNS ${typeLabel}: ${qStr} → ${answerSnippet}`;
        result.info = `DNS Standard query response ${transactionID} ${qStr} ${answerSnippet}`;
      }
    }

    // ────────────────────────────────────────────
    // HTTP (heuristic / text-based detection)
    // ────────────────────────────────────────────

    /**
     * Attempt to detect and parse HTTP from a TCP payload.
     *
     * Detection heuristics:
     *   - Request:  first line starts with a known HTTP method + space.
     *   - Response: first line starts with "HTTP/".
     *
     * @param {Uint8Array} buf
     * @param {number}     offset   Payload start.
     * @param {number}     length   Payload length.
     * @param {object}     result
     */
    _tryDecodeHTTP(buf, offset, length, result) {
      // Decode the payload as UTF-8 text.
      const text = safeUTF8(buf, offset, Math.min(length, 8192));
      if (!text) return;

      const lines = text.split(/\r?\n/);
      const firstLine = lines[0] || '';

      let httpFields = null;

      // --- Request detection ---
      const isRequest = HTTP_METHODS.some((m) => firstLine.startsWith(m + ' '));
      if (isRequest) {
        const parts = firstLine.split(' ');
        const method = parts[0];
        const uri = parts[1] || '/';
        const httpVersion = parts[2] || 'HTTP/1.1';

        // Parse headers (everything after the first line until blank line).
        const headers = this._parseHTTPHeaders(lines, 1);

        httpFields = { type: 'request', method, uri, version: httpVersion, headers };

        result.protocol = 'HTTP';
        result.summary = `HTTP ${method} ${uri}`;
        result.info = `${method} ${uri} ${httpVersion}`;
      }

      // --- Response detection ---
      if (!isRequest && firstLine.startsWith('HTTP/')) {
        const parts = firstLine.split(' ');
        const httpVersion = parts[0];
        const statusCode = parseInt(parts[1], 10) || 0;
        const statusText = parts.slice(2).join(' ');

        const headers = this._parseHTTPHeaders(lines, 1);

        httpFields = { type: 'response', version: httpVersion, statusCode, statusText, headers };

        result.protocol = 'HTTP';
        result.summary = `HTTP ${statusCode} ${statusText}`;
        result.info = `${httpVersion} ${statusCode} ${statusText}`;
      }

      if (httpFields) {
        result.layers.push({ name: 'HTTP', fields: httpFields });
      }
    }

    /**
     * Parse HTTP header lines into a key→value map.
     * Stops at the first blank line.
     * @param {string[]} lines     Array of text lines.
     * @param {number}   startIdx  Index of the first header line.
     * @returns {Object<string, string>}
     */
    _parseHTTPHeaders(lines, startIdx) {
      const headers = {};
      for (let i = startIdx; i < lines.length; i++) {
        const line = lines[i];
        if (line.trim() === '') break; // blank line ends headers
        const colonIdx = line.indexOf(':');
        if (colonIdx > 0) {
          const key = line.substring(0, colonIdx).trim();
          const value = line.substring(colonIdx + 1).trim();
          headers[key] = value;
        }
      }
      return headers;
    }

    // ────────────────────────────────────────────
    // Default summary builder
    // ────────────────────────────────────────────

    /**
     * Build a generic one-line summary from what has been decoded so far.
     * Called only when no sub-decoder set a more specific summary.
     * @param {object} result
     * @returns {string}
     */
    _buildDefaultSummary(result) {
      const src = result.srcIP || '?';
      const dst = result.dstIP || '?';
      const proto = result.protocol || 'Unknown';

      if (result.srcPort != null && result.dstPort != null) {
        return `${src}:${result.srcPort} → ${dst}:${result.dstPort} | ${proto}`;
      }
      return `${src} → ${dst} | ${proto}`;
    }
  }

  // ──────────────────────────────────────────────
  // Global export
  // ──────────────────────────────────────────────
  window.ProtocolDecoder = ProtocolDecoder;
})();
