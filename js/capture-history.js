/**
 * capture-history.js — Session-Only Capture History Manager
 * Stores previous capture data IN MEMORY only — clears when the tab is closed.
 * If the user analyzes multiple files in the same session, they can switch
 * back to previously analyzed captures.
 * Exports: window.CaptureHistory
 */
'use strict';

class CaptureHistory {
  constructor() {
    // In-memory store — lives only for this browser session
    this.captures = [];
  }

  /** No-op open (kept for API compatibility) */
  async open() {
    return true;
  }

  /** Generate a unique ID */
  _generateId() {
    return Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8);
  }

  /**
   * Save a capture analysis to session history.
   * @param {Object} data - { fileName, fileSize, fileBuffer (ArrayBuffer),
   *   decodedPackets, alerts, stats }
   * @returns {string} The saved capture ID
   */
  async save(data) {
    const record = {
      id: this._generateId(),
      timestamp: Date.now(),
      fileName: data.fileName,
      fileSize: data.fileSize,
      fileBuffer: data.fileBuffer,        // raw ArrayBuffer for re-parse
      packetCount: data.decodedPackets.length,
      alertCount: data.alerts.length,
      protocols: [...new Set(data.decodedPackets.map(p => p.protocol))],
      stats: {
        duration: data.stats?.duration || '—',
        totalBytes: data.stats?.totalBytes || 0,
        rate: data.stats?.rate || 0,
      },
      alertSummary: {
        critical: data.alerts.filter(a => a.severity === 'critical').length,
        high: data.alerts.filter(a => a.severity === 'high').length,
        medium: data.alerts.filter(a => a.severity === 'medium').length,
        low: data.alerts.filter(a => a.severity === 'low').length,
      }
    };

    this.captures.push(record);
    return record.id;
  }

  /**
   * Get all saved captures from this session, sorted by most recent first.
   * Returns metadata only (no fileBuffer) for listing.
   */
  async list() {
    return this.captures
      .map(r => ({
        id: r.id,
        timestamp: r.timestamp,
        fileName: r.fileName,
        fileSize: r.fileSize,
        packetCount: r.packetCount,
        alertCount: r.alertCount,
        protocols: r.protocols,
        stats: r.stats,
        alertSummary: r.alertSummary,
      }))
      .sort((a, b) => b.timestamp - a.timestamp);
  }

  /**
   * Load a full capture record (including fileBuffer) by ID.
   */
  async load(id) {
    return this.captures.find(r => r.id === id) || null;
  }

  /**
   * Delete a capture by ID.
   */
  async delete(id) {
    this.captures = this.captures.filter(r => r.id !== id);
  }

  /**
   * Clear all history.
   */
  async clearAll() {
    this.captures = [];
  }

  /**
   * Format a timestamp for display.
   */
  static formatDate(ts) {
    const d = new Date(ts);
    const now = new Date();
    const diff = now - d;

    // Within last minute
    if (diff < 60000) return 'Just now';
    // Within last hour
    if (diff < 3600000) return `${Math.floor(diff / 60000)}m ago`;
    // Within last day
    if (diff < 86400000) return `${Math.floor(diff / 3600000)}h ago`;
    // Within last week
    if (diff < 604800000) return `${Math.floor(diff / 86400000)}d ago`;

    // Older — show date
    return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: d.getFullYear() !== now.getFullYear() ? 'numeric' : undefined });
  }

  /**
   * Format bytes for display.
   */
  static formatBytes(bytes) {
    if (!bytes || bytes === 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB'];
    const k = 1024;
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + units[i];
  }
}

window.CaptureHistory = CaptureHistory;
