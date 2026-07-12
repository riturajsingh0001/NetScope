/**
 * pcap-parser.js
 *
 * Client-side JavaScript module for parsing PCAP (Packet Capture) binary files.
 * Supports both standard (microsecond) and nanosecond-resolution variants,
 * with automatic endianness detection.
 *
 * Usage:
 *   const parser = new PcapParser();
 *   const result = parser.parse(arrayBuffer);
 *   console.log(result.globalHeader);
 *   console.log(result.packets);
 *
 * Exported globally via `window.PcapParser`.
 */

(function () {
  'use strict';

  // ---------------------------------------------------------------------------
  // Constants
  // ---------------------------------------------------------------------------

  /** Magic numbers used to identify PCAP files and their byte order. */
  const MAGIC = Object.freeze({
    /** Little-endian, microsecond timestamps. */
    NATIVE_USEC:  0xa1b2c3d4,
    /** Big-endian, microsecond timestamps (byte-swapped native). */
    SWAPPED_USEC: 0xd4c3b2a1,
    /** Little-endian, nanosecond timestamps. */
    NATIVE_NSEC:  0xa1b23c4d,
    /** Big-endian, nanosecond timestamps (byte-swapped native). */
    SWAPPED_NSEC: 0x4d3cb2a1,
  });

  /** Size of the PCAP global (file) header in bytes. */
  const GLOBAL_HEADER_SIZE = 24;

  /** Size of each per-packet record header in bytes. */
  const PACKET_HEADER_SIZE = 16;

  // ---------------------------------------------------------------------------
  // PcapParser
  // ---------------------------------------------------------------------------

  /**
   * Parser for PCAP binary files.
   *
   * Handles both microsecond and nanosecond timestamp variants and
   * automatically detects the byte order of the file.
   */
  class PcapParser {

    // -------------------------------------------------------------------------
    // Public API
    // -------------------------------------------------------------------------

    /**
     * Parse a PCAP file from an ArrayBuffer.
     *
     * @param {ArrayBuffer} arrayBuffer - Raw binary content of the .pcap file.
     * @returns {{
     *   globalHeader: {
     *     magicNumber: number,
     *     versionMajor: number,
     *     versionMinor: number,
     *     thisZone: number,
     *     sigFigs: number,
     *     snapLen: number,
     *     network: number
     *   },
     *   packets: Array<{
     *     timestampSec: number,
     *     timestampUsec: number,
     *     includedLength: number,
     *     originalLength: number,
     *     data: Uint8Array,
     *     timestamp: Date
     *   }>
     * }}
     * @throws {Error} If the buffer is too small or has an unrecognised magic number.
     */
    parse(arrayBuffer) {
      if (!(arrayBuffer instanceof ArrayBuffer)) {
        throw new TypeError('parse() expects an ArrayBuffer argument.');
      }

      if (arrayBuffer.byteLength < GLOBAL_HEADER_SIZE) {
        throw new Error(
          `File is too small to contain a valid PCAP global header ` +
          `(got ${arrayBuffer.byteLength} bytes, need at least ${GLOBAL_HEADER_SIZE}).`
        );
      }

      const view = new DataView(arrayBuffer);

      // --- Detect endianness and timestamp resolution from the magic number ---
      const { littleEndian, nanoseconds } = this._detectEndianness(view);

      // --- Read the 24-byte global header ---
      const globalHeader = this._readGlobalHeader(view, littleEndian);

      // --- Read all packet records ---
      const packets = this._readPackets(
        view,
        arrayBuffer,
        littleEndian,
        nanoseconds,
      );

      return { globalHeader, packets };
    }

    // -------------------------------------------------------------------------
    // Private helpers
    // -------------------------------------------------------------------------

    /**
     * Determine byte order and timestamp resolution from the magic number.
     *
     * @param {DataView} view - DataView over the PCAP buffer.
     * @returns {{ littleEndian: boolean, nanoseconds: boolean }}
     * @private
     */
    _detectEndianness(view) {
      // Read the first 4 bytes as a big-endian uint32 so we can compare the
      // raw byte pattern regardless of the host platform's native endianness.
      const raw = view.getUint32(0, false); // big-endian read

      switch (raw) {
        case MAGIC.NATIVE_USEC:
          // File bytes are 0xa1 0xb2 0xc3 0xd4 → big-endian file, µs
          // When read as big-endian the value equals NATIVE_USEC.
          // But the PCAP convention is: this pattern means the writer was
          // little-endian. We need to read multi-byte fields as little-endian.
          //
          // CORRECTION: The convention is simpler than it looks.
          //   • If reading the first 4 bytes as *little-endian* yields 0xa1b2c3d4
          //     the file is little-endian.
          //   • If reading them as *big-endian* yields 0xa1b2c3d4 the file is
          //     big-endian.
          //
          // We read as big-endian above, so if the value matches NATIVE_USEC
          // the file is big-endian.  Let's re-check with a little-endian read
          // to be certain.
          break; // fall through to the canonical check below

        default:
          break;
      }

      // Canonical detection: try little-endian first (most common on modern HW).
      const magicLE = view.getUint32(0, true);  // little-endian read
      const magicBE = view.getUint32(0, false);  // big-endian read

      if (magicLE === MAGIC.NATIVE_USEC) {
        return { littleEndian: true, nanoseconds: false };
      }
      if (magicBE === MAGIC.NATIVE_USEC) {
        // The same byte sequence read big-endian matches → file is big-endian.
        return { littleEndian: false, nanoseconds: false };
      }
      if (magicLE === MAGIC.NATIVE_NSEC) {
        return { littleEndian: true, nanoseconds: true };
      }
      if (magicBE === MAGIC.NATIVE_NSEC) {
        return { littleEndian: false, nanoseconds: true };
      }

      // Also accept the swapped constants when read natively.
      if (magicLE === MAGIC.SWAPPED_USEC || magicBE === MAGIC.SWAPPED_USEC) {
        // 0xd4c3b2a1 is the byte-swap of 0xa1b2c3d4.
        // If LE read gives this value, the file is actually big-endian.
        const isLE = magicBE === MAGIC.SWAPPED_USEC;
        return { littleEndian: isLE, nanoseconds: false };
      }
      if (magicLE === MAGIC.SWAPPED_NSEC || magicBE === MAGIC.SWAPPED_NSEC) {
        const isLE = magicBE === MAGIC.SWAPPED_NSEC;
        return { littleEndian: isLE, nanoseconds: true };
      }

      // Build a hex string of the first 4 bytes for a helpful error message.
      const hexBytes = Array.from(new Uint8Array(view.buffer, view.byteOffset, 4))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join(' ');

      throw new Error(
        `Unrecognised PCAP magic number (first 4 bytes: ${hexBytes}). ` +
        `Expected one of: 0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1.`
      );
    }

    /**
     * Read the 24-byte PCAP global (file) header.
     *
     * Layout (all fields are 32-bit or 16-bit unsigned integers):
     *   Offset  Size  Field
     *   0       4     magic_number
     *   4       2     version_major
     *   6       2     version_minor
     *   8       4     thiszone  (GMT-to-local correction, usually 0)
     *   12      4     sigfigs   (accuracy of timestamps, usually 0)
     *   16      4     snaplen   (max bytes captured per packet)
     *   20      4     network   (link-layer header type)
     *
     * @param {DataView} view - DataView over the PCAP buffer.
     * @param {boolean} le - True to read as little-endian.
     * @returns {object} Parsed global header fields.
     * @private
     */
    _readGlobalHeader(view, le) {
      return {
        magicNumber:  view.getUint32(0, le),
        versionMajor: view.getUint16(4, le),
        versionMinor: view.getUint16(6, le),
        thisZone:     view.getInt32(8, le),   // signed – timezone offset
        sigFigs:      view.getUint32(12, le),
        snapLen:      view.getUint32(16, le),
        network:      view.getUint32(20, le),
      };
    }

    /**
     * Iterate through all packet records following the global header.
     *
     * Each packet record consists of a 16-byte header:
     *   Offset  Size  Field
     *   0       4     ts_sec    (timestamp seconds)
     *   4       4     ts_usec   (timestamp microseconds or nanoseconds)
     *   8       4     incl_len  (number of bytes of packet data saved)
     *   12      4     orig_len  (actual length of packet on the wire)
     *
     * Followed by `incl_len` bytes of captured packet data.
     *
     * @param {DataView} view - DataView over the PCAP buffer.
     * @param {ArrayBuffer} buffer - Underlying ArrayBuffer (for slicing data).
     * @param {boolean} le - True to read as little-endian.
     * @param {boolean} nanoseconds - True if sub-second field is in nanoseconds.
     * @returns {Array<object>} Array of parsed packet records.
     * @private
     */
    _readPackets(view, buffer, le, nanoseconds) {
      const packets = [];
      const totalLength = buffer.byteLength;
      let offset = GLOBAL_HEADER_SIZE;

      while (offset < totalLength) {
        // --- Guard: ensure we can read a full packet header ----------------
        if (offset + PACKET_HEADER_SIZE > totalLength) {
          // Truncated packet header at end of file – stop gracefully.
          break;
        }

        const timestampSec    = view.getUint32(offset, le);
        const timestampUsec   = view.getUint32(offset + 4, le);
        const includedLength  = view.getUint32(offset + 8, le);
        const originalLength  = view.getUint32(offset + 12, le);

        offset += PACKET_HEADER_SIZE;

        // --- Guard: sanity-check includedLength ---------------------------
        // A wildly large value usually means the file is corrupt or truncated.
        if (includedLength > totalLength - offset) {
          // Capture whatever bytes remain (truncated packet).
          const available = totalLength - offset;
          const data = available > 0
            ? new Uint8Array(buffer, offset, available)
            : new Uint8Array(0);

          packets.push({
            timestampSec,
            timestampUsec,
            includedLength,
            originalLength,
            data,
            timestamp: this._toDate(timestampSec, timestampUsec, nanoseconds),
          });

          // No more data after this partial packet.
          break;
        }

        // --- Read packet data ---------------------------------------------
        // Handle zero-length packets (e.g. keep-alive markers).
        const data = includedLength > 0
          ? new Uint8Array(buffer, offset, includedLength)
          : new Uint8Array(0);

        packets.push({
          timestampSec,
          timestampUsec,
          includedLength,
          originalLength,
          data,
          timestamp: this._toDate(timestampSec, timestampUsec, nanoseconds),
        });

        offset += includedLength;
      }

      return packets;
    }

    /**
     * Convert PCAP timestamp fields into a JavaScript Date object.
     *
     * @param {number} sec - Seconds since Unix epoch (1970-01-01 00:00:00 UTC).
     * @param {number} subsec - Sub-second component (microseconds or nanoseconds).
     * @param {boolean} nanoseconds - True if `subsec` is in nanoseconds.
     * @returns {Date} Corresponding JS Date (millisecond precision).
     * @private
     */
    _toDate(sec, subsec, nanoseconds) {
      // JS Date works in milliseconds since epoch.
      const ms = nanoseconds
        ? (subsec / 1_000_000)   // ns → ms
        : (subsec / 1_000);      // µs → ms

      return new Date(sec * 1000 + ms);
    }
  }

  // ---------------------------------------------------------------------------
  // Global export (no ES modules)
  // ---------------------------------------------------------------------------
  window.PcapParser = PcapParser;

})();
