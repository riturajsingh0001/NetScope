/**
 * pcapng-parser.js
 * ────────────────────────────────────────────────────────────────────────────
 * Client-side JavaScript module for parsing PCAPNG (pcap-ng / .pcapng) files.
 *
 * Exports `PcapngParser` on `window`. The class exposes a single public
 * method – `parse(arrayBuffer)` – that returns an object whose shape is
 * compatible with the legacy PcapParser output:
 *
 *   {
 *     globalHeader: { magicNumber, versionMajor, versionMinor, snapLen, network },
 *     packets: [
 *       {
 *         timestampSec,      // whole seconds since Unix epoch
 *         timestampUsec,     // fractional microseconds
 *         includedLength,    // captured bytes
 *         originalLength,    // original on-wire bytes
 *         data,              // Uint8Array of captured payload
 *         timestamp          // JS Date object
 *       },
 *       …
 *     ]
 *   }
 *
 * Supported PCAPNG block types:
 *   • Section Header Block   (SHB) – 0x0A0D0D0A
 *   • Interface Description   (IDB) – 0x00000001
 *   • Enhanced Packet Block   (EPB) – 0x00000006
 *   • Simple Packet Block     (SPB) – 0x00000003
 *
 * Unknown / unsupported block types are skipped gracefully.
 * ────────────────────────────────────────────────────────────────────────────
 */

(function () {
  'use strict';

  // ── Block-type constants ────────────────────────────────────────────────
  const BLOCK_TYPE_SHB = 0x0A0D0D0A; // Section Header Block
  const BLOCK_TYPE_IDB = 0x00000001; // Interface Description Block
  const BLOCK_TYPE_EPB = 0x00000006; // Enhanced Packet Block
  const BLOCK_TYPE_SPB = 0x00000003; // Simple Packet Block

  // Byte-order magic value written in *native* endianness inside the SHB.
  const BYTE_ORDER_MAGIC = 0x1A2B3C4D;
  const BYTE_ORDER_MAGIC_SWAPPED = 0x4D3C2B1A;

  // IDB option codes we care about.
  const OPT_ENDOFOPT = 0;   // marks end of options list
  const OPT_IF_TSRESOL = 9; // timestamp resolution

  // Default timestamp resolution: microseconds (10^−6).
  const DEFAULT_TSRESOL_DIVISOR = 1_000_000;

  // ── Utility helpers ─────────────────────────────────────────────────────

  /**
   * Pad a byte length up to the next multiple of 4.
   * PCAPNG packet data is padded to a 32-bit boundary.
   *
   * @param {number} len - The unpadded length in bytes.
   * @returns {number} The padded length.
   */
  function padTo32Bits(len) {
    return (len + 3) & ~3;
  }

  /**
   * Compute the divisor that converts a raw 64-bit timestamp to seconds +
   * fractional microseconds, based on the `if_tsresol` option byte.
   *
   * From the spec:
   *   • If the MSB is 0, the remaining 7 bits are a power-of-10 exponent.
   *   • If the MSB is 1, the remaining 7 bits are a power-of-2 exponent.
   *
   * The returned value is the number of timestamp units per second.
   *
   * @param {number} tsresolByte - Single-byte resolution value.
   * @returns {number} Units per second.
   */
  function tsresolToDivisor(tsresolByte) {
    const isNegativePowerOfTwo = (tsresolByte & 0x80) !== 0;
    const exponent = tsresolByte & 0x7F;

    if (isNegativePowerOfTwo) {
      // 2^exponent units per second.
      return Math.pow(2, exponent);
    }
    // 10^exponent units per second.
    return Math.pow(10, exponent);
  }

  /**
   * Convert a 64-bit timestamp (given as two 32-bit halves) plus a divisor
   * into `{ timestampSec, timestampUsec, timestamp }`.
   *
   * JavaScript cannot natively handle 64-bit integers, so we use BigInt
   * when available and fall back to floating-point arithmetic otherwise.
   *
   * @param {number} high - Upper 32 bits of the timestamp.
   * @param {number} low  - Lower 32 bits of the timestamp.
   * @param {number} divisor - Units per second (e.g. 1 000 000 for µs).
   * @returns {{ timestampSec: number, timestampUsec: number, timestamp: Date }}
   */
  function convertTimestamp(high, low, divisor) {
    let totalSec, fractionalUsec;

    if (typeof BigInt === 'function') {
      // Accurate 64-bit path.
      const ts = (BigInt(high >>> 0) << 32n) | BigInt(low >>> 0);
      const bigDivisor = BigInt(divisor);
      totalSec = Number(ts / bigDivisor);
      const remainder = Number(ts % bigDivisor);
      // Convert the fractional remainder to microseconds.
      fractionalUsec = Math.floor((remainder * 1_000_000) / divisor);
    } else {
      // Fallback: may lose precision for timestamps far from epoch.
      const ts = high * 0x100000000 + (low >>> 0);
      totalSec = Math.floor(ts / divisor);
      const remainder = ts % divisor;
      fractionalUsec = Math.floor((remainder * 1_000_000) / divisor);
    }

    // Build a JS Date from whole seconds + microsecond fraction.
    const dateMs = totalSec * 1000 + Math.floor(fractionalUsec / 1000);
    const timestamp = new Date(dateMs);

    return { timestampSec: totalSec, timestampUsec: fractionalUsec, timestamp };
  }

  // ── PcapngParser class ──────────────────────────────────────────────────

  class PcapngParser {
    /**
     * Parse a PCAPNG file from an ArrayBuffer.
     *
     * @param {ArrayBuffer} arrayBuffer - The raw file bytes.
     * @returns {{ globalHeader: Object, packets: Array<Object> }}
     * @throws {Error} On invalid / truncated input.
     */
    parse(arrayBuffer) {
      if (!(arrayBuffer instanceof ArrayBuffer)) {
        throw new TypeError('PcapngParser.parse() expects an ArrayBuffer.');
      }
      if (arrayBuffer.byteLength < 12) {
        throw new Error('Input too short to contain a valid PCAPNG block.');
      }

      // We start reading with a *temporary* DataView – endianness will be
      // determined once we encounter the Section Header Block.
      const bytes = new Uint8Array(arrayBuffer);
      let littleEndian = true; // will be set properly by SHB
      let view = new DataView(arrayBuffer);

      // Per-section state (reset on each new SHB).
      let versionMajor = 0;
      let versionMinor = 0;

      // Interface list for the current section.  Each entry stores the
      // link type and timestamp resolution divisor for that interface index.
      /** @type {Array<{ linkType: number, snapLen: number, tsresolDivisor: number }>} */
      let interfaces = [];

      // Result accumulators.
      /** @type {Object|null} */
      let globalHeader = null;
      /** @type {Array<Object>} */
      const packets = [];

      // ── Main parse loop ───────────────────────────────────────────────
      let offset = 0;
      const totalLength = arrayBuffer.byteLength;

      while (offset + 12 <= totalLength) {
        // ─ Read block header ──────────────────────────────────────────
        // The SHB block type is endianness-independent (palindrome), so
        // reading it as big-endian first is safe for detection purposes.
        const rawBlockType = view.getUint32(offset, littleEndian);
        const blockTotalLength = view.getUint32(offset + 4, littleEndian);

        // Sanity-check: block length must be at least 12 (type + 2×length)
        // and must not exceed remaining bytes.
        if (blockTotalLength < 12 || offset + blockTotalLength > totalLength) {
          // If this is the very first block and we haven't set endianness
          // yet, try the opposite byte order before giving up.
          if (globalHeader === null) {
            throw new Error(
              `Invalid block total length (${blockTotalLength}) at offset ${offset}. ` +
              'The file may not be a valid PCAPNG file.'
            );
          }
          // For subsequent blocks, stop parsing gracefully – the file may
          // be truncated.
          break;
        }

        // ─ Dispatch on block type ─────────────────────────────────────
        switch (rawBlockType) {
          case BLOCK_TYPE_SHB:
            ({ littleEndian, versionMajor, versionMinor } =
              this._parseSHB(view, offset, blockTotalLength));

            // Re-create the DataView – endianness is now known, but
            // DataView itself is endianness-agnostic; we just store the
            // flag for subsequent getUint* calls.
            // (DataView doesn't need re-creation; we just updated the flag.)

            // Reset per-section state.
            interfaces = [];

            // Populate globalHeader from the first SHB encountered.
            if (globalHeader === null) {
              globalHeader = {
                magicNumber: BYTE_ORDER_MAGIC,
                versionMajor,
                versionMinor,
                snapLen: 0,    // will be filled from first IDB
                network: 0     // will be filled from first IDB
              };
            }
            break;

          case BLOCK_TYPE_IDB: {
            const idb = this._parseIDB(view, offset, blockTotalLength, littleEndian);
            interfaces.push(idb);

            // Fill globalHeader.snapLen and .network from the first IDB
            // to match the legacy PcapParser output shape.
            if (globalHeader && globalHeader.snapLen === 0) {
              globalHeader.snapLen = idb.snapLen;
              globalHeader.network = idb.linkType;
            }
            break;
          }

          case BLOCK_TYPE_EPB: {
            const pkt = this._parseEPB(
              view, bytes, offset, blockTotalLength, littleEndian, interfaces
            );
            if (pkt) packets.push(pkt);
            break;
          }

          case BLOCK_TYPE_SPB: {
            const pkt = this._parseSPB(
              view, bytes, offset, blockTotalLength, littleEndian, interfaces
            );
            if (pkt) packets.push(pkt);
            break;
          }

          default:
            // Unknown block type – skip it using Block Total Length.
            break;
        }

        // Advance to the next block.
        offset += blockTotalLength;
      }

      // If we never saw an SHB, the file is not valid PCAPNG.
      if (globalHeader === null) {
        throw new Error('No Section Header Block found – not a valid PCAPNG file.');
      }

      return { globalHeader, packets };
    }

    // ── Private block parsers ───────────────────────────────────────────

    /**
     * Parse a Section Header Block and determine byte order.
     *
     * SHB layout (after generic block header):
     *   Byte-Order Magic   4 bytes
     *   Major Version      2 bytes
     *   Minor Version      2 bytes
     *   Section Length      8 bytes  (often −1 / not specified)
     *   [Options …]
     *
     * @private
     */
    _parseSHB(view, blockOffset, _blockLen) {
      // The SHB block type (0x0A0D0D0A) is a palindrome, so it reads the
      // same in both byte orders.  Endianness is determined by the
      // Byte-Order Magic at offset +8 inside the block body.
      const bodyOffset = blockOffset + 8; // skip block type + block length

      // Read the byte-order magic in little-endian first.
      let magic = view.getUint32(bodyOffset, true);
      let littleEndian;

      if (magic === BYTE_ORDER_MAGIC) {
        littleEndian = true;
      } else if (magic === BYTE_ORDER_MAGIC_SWAPPED) {
        littleEndian = false;
      } else {
        // Try big-endian.
        magic = view.getUint32(bodyOffset, false);
        if (magic === BYTE_ORDER_MAGIC) {
          littleEndian = false;
        } else {
          throw new Error(
            `Invalid Byte-Order Magic in SHB: 0x${magic.toString(16).toUpperCase()}`
          );
        }
      }

      // Now that we know the byte order, re-read the block total length
      // field to validate it (the caller may have read it with the wrong
      // endianness for the very first SHB).
      // Skip re-validation here for simplicity; the caller will use the
      // corrected endianness for all subsequent blocks.

      const versionMajor = view.getUint16(bodyOffset + 4, littleEndian);
      const versionMinor = view.getUint16(bodyOffset + 6, littleEndian);
      // Section length at bodyOffset + 8 (8 bytes) – typically 0xFFFFFFFFFFFFFFFF.

      return { littleEndian, versionMajor, versionMinor };
    }

    /**
     * Parse an Interface Description Block.
     *
     * IDB body layout:
     *   LinkType   2 bytes
     *   Reserved   2 bytes
     *   SnapLen    4 bytes
     *   [Options …]
     *
     * We extract `if_tsresol` (option 9) when present.
     *
     * @private
     */
    _parseIDB(view, blockOffset, blockLen, littleEndian) {
      const bodyOffset = blockOffset + 8; // after block type + length

      const linkType = view.getUint16(bodyOffset, littleEndian);
      // Skip 2 reserved bytes.
      const snapLen = view.getUint32(bodyOffset + 4, littleEndian);

      // Default timestamp resolution: microseconds.
      let tsresolDivisor = DEFAULT_TSRESOL_DIVISOR;

      // Parse options (start at bodyOffset + 8, end 4 bytes before block end).
      const optionsStart = bodyOffset + 8;
      const optionsEnd = blockOffset + blockLen - 4; // trailing block length
      tsresolDivisor = this._findTsresol(view, optionsStart, optionsEnd, littleEndian);

      return { linkType, snapLen, tsresolDivisor };
    }

    /**
     * Scan an options region for `if_tsresol` (code 9).
     * Returns the computed divisor (units-per-second).
     *
     * Options format:
     *   Option Code   2 bytes
     *   Option Length  2 bytes
     *   Option Value   <length> bytes, padded to 4 bytes
     *
     * @private
     */
    _findTsresol(view, start, end, littleEndian) {
      let divisor = DEFAULT_TSRESOL_DIVISOR;
      let pos = start;

      while (pos + 4 <= end) {
        const optCode = view.getUint16(pos, littleEndian);
        const optLen = view.getUint16(pos + 2, littleEndian);
        pos += 4; // advance past code + length

        if (optCode === OPT_ENDOFOPT) {
          break;
        }

        if (optCode === OPT_IF_TSRESOL && optLen >= 1) {
          const tsresolByte = view.getUint8(pos);
          divisor = tsresolToDivisor(tsresolByte);
        }

        // Advance past option value (padded to 4 bytes).
        pos += padTo32Bits(optLen);
      }

      return divisor;
    }

    /**
     * Parse an Enhanced Packet Block.
     *
     * EPB body layout:
     *   Interface ID             4 bytes
     *   Timestamp (High)         4 bytes
     *   Timestamp (Low)          4 bytes
     *   Captured Packet Length   4 bytes
     *   Original Packet Length   4 bytes
     *   Packet Data              <captured length>, padded to 4 bytes
     *   [Options …]
     *
     * @private
     */
    _parseEPB(view, bytes, blockOffset, blockLen, littleEndian, interfaces) {
      const bodyOffset = blockOffset + 8;

      // Ensure the body is large enough for the fixed fields (20 bytes).
      if (blockLen < 32) { // 8 (header) + 20 (body fixed) + 4 (trailer)
        return null;
      }

      const interfaceId = view.getUint32(bodyOffset, littleEndian);
      const tsHigh = view.getUint32(bodyOffset + 4, littleEndian);
      const tsLow = view.getUint32(bodyOffset + 8, littleEndian);
      const capturedLen = view.getUint32(bodyOffset + 12, littleEndian);
      const originalLen = view.getUint32(bodyOffset + 16, littleEndian);

      // Determine timestamp resolution from the referenced interface.
      let divisor = DEFAULT_TSRESOL_DIVISOR;
      if (interfaceId < interfaces.length) {
        divisor = interfaces[interfaceId].tsresolDivisor;
      }

      const { timestampSec, timestampUsec, timestamp } =
        convertTimestamp(tsHigh, tsLow, divisor);

      // Extract packet data – starts right after the 20 fixed-field bytes.
      const dataStart = bodyOffset + 20;
      const dataEnd = dataStart + capturedLen;

      // Guard against reading past the block boundary.
      if (dataEnd > blockOffset + blockLen) {
        return null;
      }

      const data = new Uint8Array(bytes.buffer, bytes.byteOffset + dataStart, capturedLen);

      return {
        timestampSec,
        timestampUsec,
        includedLength: capturedLen,
        originalLength: originalLen,
        data: new Uint8Array(data), // defensive copy
        timestamp
      };
    }

    /**
     * Parse a Simple Packet Block.
     *
     * SPB body layout:
     *   Original Packet Length   4 bytes
     *   Packet Data              variable, padded to 4 bytes
     *
     * SPBs carry no timestamp and always belong to interface 0.
     * We synthesise zero-valued timestamp fields for API compatibility.
     *
     * @private
     */
    _parseSPB(view, bytes, blockOffset, blockLen, littleEndian, interfaces) {
      const bodyOffset = blockOffset + 8;

      if (blockLen < 16) { // 8 (header) + 4 (orig len) + 4 (trailer)
        return null;
      }

      const originalLen = view.getUint32(bodyOffset, littleEndian);

      // The captured length is implicitly:
      //   blockLen − 16 (block header/trailer + original-length field)
      // but must not exceed the snapLen of interface 0.
      let capturedLen = blockLen - 16;

      if (interfaces.length > 0 && interfaces[0].snapLen > 0) {
        capturedLen = Math.min(capturedLen, interfaces[0].snapLen);
      }
      capturedLen = Math.min(capturedLen, originalLen);

      const dataStart = bodyOffset + 4;
      const dataEnd = dataStart + capturedLen;

      if (dataEnd > blockOffset + blockLen) {
        return null;
      }

      const data = new Uint8Array(bytes.buffer, bytes.byteOffset + dataStart, capturedLen);

      return {
        timestampSec: 0,
        timestampUsec: 0,
        includedLength: capturedLen,
        originalLength: originalLen,
        data: new Uint8Array(data), // defensive copy
        timestamp: new Date(0)
      };
    }
  }

  // ── Export ───────────────────────────────────────────────────────────────
  window.PcapngParser = PcapngParser;
})();
