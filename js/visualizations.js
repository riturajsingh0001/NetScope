/**
 * visualizations.js — Interactive Network Traffic Charts
 *
 * Renders animated, HiDPI-aware charts on HTML5 Canvas elements.
 * Designed for a cybersecurity dark-theme dashboard.
 *
 * Exports: window.Visualizations
 */

'use strict';

class Visualizations {
  // ─── Theme constants ───────────────────────────────────────────────
  static COLORS = [
    '#00f0ff', // cyan
    '#ff006e', // magenta
    '#7b2ff7', // purple
    '#00e676', // green
    '#ff9100', // amber
    '#ff5252', // red
    '#448aff', // blue
    '#e040fb', // pink
  ];

  static TEXT_COLOR = '#e0e0e0';
  static GRID_COLOR = 'rgba(255,255,255,0.08)';
  static FONT = '12px Inter, sans-serif';
  static FONT_BOLD = 'bold 12px Inter, sans-serif';
  static FONT_LARGE = 'bold 22px Inter, sans-serif';
  static FONT_SMALL = '10px Inter, sans-serif';

  /** Port classification thresholds */
  static PORT_WELL_KNOWN = 1024;
  static PORT_REGISTERED = 49152;

  /** Histogram bucket boundaries (upper inclusive) */
  static SIZE_BUCKETS = [64, 128, 256, 512, 1024, 1500, Infinity];
  static SIZE_LABELS = [
    '0–64', '65–128', '129–256', '257–512',
    '513–1024', '1025–1500', '1500+',
  ];

  constructor() {
    /**
     * Track active animation frame IDs and resize listeners so we can
     * tear them down before re-rendering on the same canvas.
     * Key = canvasId, Value = { animId, resizeHandler, tooltip }
     */
    this._active = new Map();
  }

  // ─── Internal helpers ──────────────────────────────────────────────

  /**
   * Cancel any running animation / resize listener for the given canvas
   * to prevent memory leaks on re-render.
   */
  _cleanup(canvasId) {
    const entry = this._active.get(canvasId);
    if (!entry) return;
    if (entry.animId) cancelAnimationFrame(entry.animId);
    if (entry.resizeHandler) {
      window.removeEventListener('resize', entry.resizeHandler);
    }
    if (entry.tooltip && entry.tooltip.parentNode) {
      entry.tooltip.parentNode.removeChild(entry.tooltip);
    }
    if (entry.mouseMoveHandler) {
      const canvas = document.getElementById(canvasId);
      if (canvas) canvas.removeEventListener('mousemove', entry.mouseMoveHandler);
    }
    if (entry.mouseLeaveHandler) {
      const canvas = document.getElementById(canvasId);
      if (canvas) canvas.removeEventListener('mouseleave', entry.mouseLeaveHandler);
    }
    this._active.delete(canvasId);
  }

  /**
   * Prepare a canvas: resolve HiDPI scaling, size to parent container.
   * Returns { canvas, ctx, width, height } where width/height are
   * CSS (logical) pixels.
   */
  _initCanvas(canvasId) {
    const canvas = document.getElementById(canvasId);
    if (!canvas) throw new Error(`Canvas #${canvasId} not found`);

    const parent = canvas.parentElement;
    const dpr = window.devicePixelRatio || 1;
    const w = parent.clientWidth;
    const h = parent.clientHeight;

    canvas.width = w * dpr;
    canvas.height = h * dpr;
    canvas.style.width = `${w}px`;
    canvas.style.height = `${h}px`;

    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0); // scale once for HiDPI

    return { canvas, ctx, width: w, height: h };
  }

  /**
   * Register a debounced resize handler that re-invokes the render
   * function. Stores references in _active for cleanup.
   */
  _registerResize(canvasId, renderFn) {
    let timer;
    const handler = () => {
      clearTimeout(timer);
      timer = setTimeout(() => renderFn(), 200);
    };
    window.addEventListener('resize', handler);

    // Merge into the active entry (animation id may already exist)
    const entry = this._active.get(canvasId) || {};
    entry.resizeHandler = handler;
    this._active.set(canvasId, entry);
  }

  /**
   * Create (or reuse) a floating tooltip element for a canvas.
   */
  _getTooltip(canvasId) {
    let tooltip = document.getElementById(`${canvasId}__tip`);
    if (!tooltip) {
      tooltip = document.createElement('div');
      tooltip.id = `${canvasId}__tip`;
      Object.assign(tooltip.style, {
        position: 'fixed',
        pointerEvents: 'none',
        background: 'rgba(20,20,30,0.92)',
        color: Visualizations.TEXT_COLOR,
        padding: '6px 12px',
        borderRadius: '6px',
        fontSize: '12px',
        fontFamily: 'Inter, sans-serif',
        border: '1px solid rgba(255,255,255,0.12)',
        boxShadow: '0 4px 16px rgba(0,0,0,0.5)',
        zIndex: '10000',
        display: 'none',
        whiteSpace: 'nowrap',
      });
      document.body.appendChild(tooltip);
    }
    const entry = this._active.get(canvasId) || {};
    entry.tooltip = tooltip;
    this._active.set(canvasId, entry);
    return tooltip;
  }

  /**
   * Ease-out cubic for smooth animation.
   */
  static _ease(t) {
    return 1 - Math.pow(1 - t, 3);
  }

  /**
   * Format large numbers with k/M suffix.
   */
  static _fmt(n) {
    if (n >= 1e6) return (n / 1e6).toFixed(1) + 'M';
    if (n >= 1e4) return (n / 1e3).toFixed(1) + 'k';
    return n.toLocaleString();
  }

  /**
   * Pick a color from the palette by index (wraps around).
   */
  static _color(i) {
    return Visualizations.COLORS[i % Visualizations.COLORS.length];
  }

  // ═══════════════════════════════════════════════════════════════════
  //  1.  PROTOCOL DONUT
  // ═══════════════════════════════════════════════════════════════════

  /**
   * Render an animated donut chart of protocol distribution.
   *
   * @param {string} canvasId   - id attribute of the <canvas>
   * @param {Object} protocolCounts  - e.g. { TCP: 150, UDP: 80, … }
   */
  renderProtocolDonut(canvasId, protocolCounts) {
    this._cleanup(canvasId);
    const self = this;

    const render = () => {
      self._cleanup(canvasId);
      const { canvas, ctx, width, height } = self._initCanvas(canvasId);
      const tooltip = self._getTooltip(canvasId);

      // Prepare data
      const labels = Object.keys(protocolCounts);
      const values = labels.map((k) => protocolCounts[k]);
      const total = values.reduce((s, v) => s + v, 0);
      if (total === 0) return;

      const cx = width / 2;
      const cy = height / 2;
      const outerR = Math.min(cx, cy) - 36;
      const innerR = outerR * 0.58;

      // Pre-compute segment angles
      const segments = values.map((v, i) => {
        const startFrac = values.slice(0, i).reduce((s, x) => s + x, 0) / total;
        const endFrac = startFrac + v / total;
        return {
          label: labels[i],
          value: v,
          pct: ((v / total) * 100).toFixed(1),
          startAngle: startFrac * Math.PI * 2 - Math.PI / 2,
          endAngle: endFrac * Math.PI * 2 - Math.PI / 2,
          color: Visualizations._color(i),
        };
      });

      // Hover state
      let hoverIdx = -1;

      const draw = (progress) => {
        ctx.clearRect(0, 0, width, height);
        const animAngle = progress * Math.PI * 2;

        segments.forEach((seg, i) => {
          const effectiveEnd = Math.min(seg.endAngle, seg.startAngle + animAngle - (seg.startAngle + Math.PI / 2) > 0
            ? animAngle - (seg.startAngle + Math.PI / 2)
            : 0);

          // Clamp to animated sweep
          const drawStart = seg.startAngle;
          const maxSweep = animAngle; // total animated radians from top
          const absStart = seg.startAngle + Math.PI / 2; // relative to 0 (top)
          if (absStart > animAngle) return; // not yet visible
          const drawEnd = Math.min(seg.endAngle, -Math.PI / 2 + animAngle);

          const expand = (i === hoverIdx) ? 8 : 0;
          const midAngle = (drawStart + drawEnd) / 2;
          const offX = expand * Math.cos(midAngle);
          const offY = expand * Math.sin(midAngle);

          ctx.beginPath();
          ctx.arc(cx + offX, cy + offY, outerR, drawStart, drawEnd);
          ctx.arc(cx + offX, cy + offY, innerR, drawEnd, drawStart, true);
          ctx.closePath();
          ctx.fillStyle = seg.color;
          ctx.fill();

          // Subtle bright edge
          ctx.strokeStyle = 'rgba(255,255,255,0.15)';
          ctx.lineWidth = 1;
          ctx.stroke();
        });

        // Center label
        if (progress > 0.5) {
          const alpha = Math.min(1, (progress - 0.5) * 4);
          ctx.globalAlpha = alpha;
          ctx.fillStyle = Visualizations.TEXT_COLOR;
          ctx.font = Visualizations.FONT_LARGE;
          ctx.textAlign = 'center';
          ctx.textBaseline = 'middle';
          ctx.fillText(Visualizations._fmt(total), cx, cy - 6);
          ctx.font = Visualizations.FONT_SMALL;
          ctx.fillStyle = 'rgba(224,224,224,0.6)';
          ctx.fillText('packets', cx, cy + 16);
          ctx.globalAlpha = 1;
        }

        // Legend (right side or below, depending on space)
        if (progress >= 1) {
          const legendX = cx + outerR + 28;
          const legendStartY = cy - (segments.length * 20) / 2;

          // Only draw legend if there is room on the right
          if (legendX + 100 < width) {
            segments.forEach((seg, i) => {
              const ly = legendStartY + i * 22;
              ctx.fillStyle = seg.color;
              ctx.fillRect(legendX, ly, 10, 10);
              ctx.fillStyle = Visualizations.TEXT_COLOR;
              ctx.font = Visualizations.FONT;
              ctx.textAlign = 'left';
              ctx.textBaseline = 'top';
              ctx.fillText(`${seg.label}  ${seg.value} (${seg.pct}%)`, legendX + 16, ly - 1);
            });
          }
        }
      };

      // Animation loop
      const duration = 900; // ms
      const start = performance.now();
      const entry = this._active.get(canvasId) || {};

      const tick = (now) => {
        const elapsed = now - start;
        const t = Math.min(1, elapsed / duration);
        const p = Visualizations._ease(t);
        draw(p);
        if (t < 1) {
          entry.animId = requestAnimationFrame(tick);
        } else {
          draw(1); // final frame
        }
      };
      entry.animId = requestAnimationFrame(tick);
      this._active.set(canvasId, entry);

      // ── Mouse interaction ──
      const hitTest = (mx, my) => {
        const dx = mx - cx;
        const dy = my - cy;
        const dist = Math.sqrt(dx * dx + dy * dy);
        if (dist < innerR || dist > outerR) return -1;
        let angle = Math.atan2(dy, dx);
        if (angle < -Math.PI / 2) angle += Math.PI * 2;
        for (let i = 0; i < segments.length; i++) {
          let sa = segments[i].startAngle;
          let ea = segments[i].endAngle;
          if (angle >= sa && angle <= ea) return i;
        }
        return -1;
      };

      const onMove = (e) => {
        const rect = canvas.getBoundingClientRect();
        const mx = e.clientX - rect.left;
        const my = e.clientY - rect.top;
        const idx = hitTest(mx, my);
        if (idx !== hoverIdx) {
          hoverIdx = idx;
          draw(1);
        }
        if (idx >= 0) {
          const seg = segments[idx];
          tooltip.innerHTML = `<strong style="color:${seg.color}">${seg.label}</strong><br>${Visualizations._fmt(seg.value)} pkts · ${seg.pct}%`;
          tooltip.style.display = 'block';
          tooltip.style.left = `${e.clientX + 14}px`;
          tooltip.style.top = `${e.clientY - 10}px`;
          canvas.style.cursor = 'pointer';
        } else {
          tooltip.style.display = 'none';
          canvas.style.cursor = 'default';
        }
      };
      const onLeave = () => {
        hoverIdx = -1;
        draw(1);
        tooltip.style.display = 'none';
        canvas.style.cursor = 'default';
      };

      canvas.addEventListener('mousemove', onMove);
      canvas.addEventListener('mouseleave', onLeave);
      entry.mouseMoveHandler = onMove;
      entry.mouseLeaveHandler = onLeave;
      this._active.set(canvasId, entry);
    };

    render();
    this._registerResize(canvasId, render);
  }

  // ═══════════════════════════════════════════════════════════════════
  //  2.  TRAFFIC TIMELINE
  // ═══════════════════════════════════════════════════════════════════

  /**
   * Render a smooth line chart of traffic over time with gradient fill.
   *
   * @param {string}   canvasId
   * @param {Array<{timestamp:number|string, count:number}>} timeData
   */
  renderTimeline(canvasId, timeData) {
    this._cleanup(canvasId);
    const self = this;

    const render = () => {
      self._cleanup(canvasId);
      const { canvas, ctx, width, height } = self._initCanvas(canvasId);

      if (!timeData || timeData.length === 0) return;

      const pad = { top: 20, right: 20, bottom: 40, left: 56 };
      const plotW = width - pad.left - pad.right;
      const plotH = height - pad.top - pad.bottom;

      const maxCount = Math.max(...timeData.map((d) => d.count), 1);
      const yTicks = self._niceAxisTicks(maxCount);

      // Map data to pixel positions
      const pts = timeData.map((d, i) => ({
        x: pad.left + (i / (timeData.length - 1 || 1)) * plotW,
        y: pad.top + plotH - (d.count / (yTicks[yTicks.length - 1] || 1)) * plotH,
        raw: d,
      }));

      // Smooth Catmull-Rom → Bezier helper
      const bezierPoints = self._catmullToBezier(pts);

      const drawFrame = (progress) => {
        ctx.clearRect(0, 0, width, height);

        // Grid lines + Y axis labels
        ctx.strokeStyle = Visualizations.GRID_COLOR;
        ctx.lineWidth = 1;
        ctx.font = Visualizations.FONT_SMALL;
        ctx.fillStyle = Visualizations.TEXT_COLOR;
        ctx.textAlign = 'right';
        ctx.textBaseline = 'middle';

        yTicks.forEach((v) => {
          const y = pad.top + plotH - (v / yTicks[yTicks.length - 1]) * plotH;
          ctx.beginPath();
          ctx.moveTo(pad.left, y);
          ctx.lineTo(width - pad.right, y);
          ctx.stroke();
          ctx.fillText(Visualizations._fmt(v), pad.left - 8, y);
        });

        // X axis labels (show ~6 labels max)
        ctx.textAlign = 'center';
        ctx.textBaseline = 'top';
        const labelStep = Math.max(1, Math.floor(timeData.length / 6));
        timeData.forEach((d, i) => {
          if (i % labelStep !== 0 && i !== timeData.length - 1) return;
          const x = pts[i].x;
          const label = self._formatTime(d.timestamp);
          ctx.fillText(label, x, height - pad.bottom + 8);
        });

        // Clipping for animation (reveal left→right)
        const revealX = pad.left + plotW * progress;
        ctx.save();
        ctx.beginPath();
        ctx.rect(0, 0, revealX, height);
        ctx.clip();

        // Gradient fill
        const grad = ctx.createLinearGradient(0, pad.top, 0, pad.top + plotH);
        grad.addColorStop(0, 'rgba(0,240,255,0.30)');
        grad.addColorStop(1, 'rgba(0,240,255,0.02)');

        ctx.beginPath();
        ctx.moveTo(pts[0].x, pad.top + plotH);
        ctx.lineTo(pts[0].x, pts[0].y);
        bezierPoints.forEach((bp) => {
          ctx.bezierCurveTo(bp.cp1x, bp.cp1y, bp.cp2x, bp.cp2y, bp.x, bp.y);
        });
        ctx.lineTo(pts[pts.length - 1].x, pad.top + plotH);
        ctx.closePath();
        ctx.fillStyle = grad;
        ctx.fill();

        // Line stroke
        ctx.beginPath();
        ctx.moveTo(pts[0].x, pts[0].y);
        bezierPoints.forEach((bp) => {
          ctx.bezierCurveTo(bp.cp1x, bp.cp1y, bp.cp2x, bp.cp2y, bp.x, bp.y);
        });
        ctx.strokeStyle = '#00f0ff';
        ctx.lineWidth = 2.5;
        ctx.lineJoin = 'round';
        ctx.stroke();

        // Dots
        pts.forEach((p) => {
          ctx.beginPath();
          ctx.arc(p.x, p.y, 3, 0, Math.PI * 2);
          ctx.fillStyle = '#00f0ff';
          ctx.fill();
        });

        ctx.restore();
      };

      // Animate
      const duration = 1000;
      const start = performance.now();
      const entry = this._active.get(canvasId) || {};

      const tick = (now) => {
        const t = Math.min(1, (now - start) / duration);
        drawFrame(Visualizations._ease(t));
        if (t < 1) {
          entry.animId = requestAnimationFrame(tick);
        }
      };
      entry.animId = requestAnimationFrame(tick);
      this._active.set(canvasId, entry);
    };

    render();
    this._registerResize(canvasId, render);
  }

  // ═══════════════════════════════════════════════════════════════════
  //  3.  TOP TALKERS – Horizontal bar chart
  // ═══════════════════════════════════════════════════════════════════

  /**
   * Render top-talker horizontal bar chart.
   *
   * @param {string} canvasId
   * @param {Array<{ip:string, packetCount:number, byteCount:number}>} talkerData
   */
  renderTopTalkers(canvasId, talkerData) {
    this._cleanup(canvasId);
    const self = this;

    const render = () => {
      self._cleanup(canvasId);
      const { canvas, ctx, width, height } = self._initCanvas(canvasId);

      const data = (talkerData || []).slice(0, 10);
      if (data.length === 0) return;

      const pad = { top: 12, right: 20, bottom: 12, left: 130 };
      const plotW = width - pad.left - pad.right;
      const plotH = height - pad.top - pad.bottom;
      const barH = Math.min(24, (plotH / data.length) * 0.65);
      const gap = (plotH - barH * data.length) / (data.length + 1);
      const maxVal = Math.max(...data.map((d) => d.packetCount), 1);

      const drawFrame = (progress) => {
        ctx.clearRect(0, 0, width, height);

        data.forEach((d, i) => {
          const y = pad.top + gap * (i + 1) + barH * i;
          const fullW = (d.packetCount / maxVal) * plotW;
          const w = fullW * progress;
          const color = Visualizations._color(i);

          // Gradient bar
          const grad = ctx.createLinearGradient(pad.left, 0, pad.left + fullW, 0);
          grad.addColorStop(0, color);
          grad.addColorStop(1, self._alphaColor(color, 0.35));

          ctx.fillStyle = grad;
          self._roundRect(ctx, pad.left, y, w, barH, 4);
          ctx.fill();

          // IP label (left)
          ctx.fillStyle = Visualizations.TEXT_COLOR;
          ctx.font = Visualizations.FONT;
          ctx.textAlign = 'right';
          ctx.textBaseline = 'middle';
          ctx.fillText(d.ip, pad.left - 8, y + barH / 2);

          // Count label (end of bar)
          if (progress > 0.6) {
            ctx.textAlign = 'left';
            ctx.font = Visualizations.FONT_SMALL;
            ctx.fillStyle = 'rgba(224,224,224,0.8)';
            ctx.fillText(
              `${Visualizations._fmt(d.packetCount)} pkts / ${self._fmtBytes(d.byteCount)}`,
              pad.left + w + 6,
              y + barH / 2,
            );
          }
        });
      };

      const duration = 700;
      const start = performance.now();
      const entry = this._active.get(canvasId) || {};

      const tick = (now) => {
        const t = Math.min(1, (now - start) / duration);
        drawFrame(Visualizations._ease(t));
        if (t < 1) {
          entry.animId = requestAnimationFrame(tick);
        }
      };
      entry.animId = requestAnimationFrame(tick);
      this._active.set(canvasId, entry);
    };

    render();
    this._registerResize(canvasId, render);
  }

  // ═══════════════════════════════════════════════════════════════════
  //  4.  PORT ACTIVITY – Vertical bar chart
  // ═══════════════════════════════════════════════════════════════════

  /**
   * @param {string} canvasId
   * @param {Array<{port:number, count:number, serviceName:string}>} portData
   */
  renderPortActivity(canvasId, portData) {
    this._cleanup(canvasId);
    const self = this;

    const render = () => {
      self._cleanup(canvasId);
      const { canvas, ctx, width, height } = self._initCanvas(canvasId);

      const data = (portData || []).slice(0, 15);
      if (data.length === 0) return;

      const pad = { top: 16, right: 16, bottom: 56, left: 52 };
      const plotW = width - pad.left - pad.right;
      const plotH = height - pad.top - pad.bottom;
      const barW = Math.min(32, (plotW / data.length) * 0.6);
      const gap = (plotW - barW * data.length) / (data.length + 1);
      const maxVal = Math.max(...data.map((d) => d.count), 1);
      const yTicks = self._niceAxisTicks(maxVal);
      const yMax = yTicks[yTicks.length - 1] || 1;

      const portColor = (port) => {
        if (port < Visualizations.PORT_WELL_KNOWN) return '#00e676';
        if (port < Visualizations.PORT_REGISTERED) return '#ff9100';
        return '#ff5252';
      };

      const drawFrame = (progress) => {
        ctx.clearRect(0, 0, width, height);

        // Y axis grid
        ctx.strokeStyle = Visualizations.GRID_COLOR;
        ctx.lineWidth = 1;
        ctx.font = Visualizations.FONT_SMALL;
        ctx.fillStyle = Visualizations.TEXT_COLOR;
        ctx.textAlign = 'right';
        ctx.textBaseline = 'middle';

        yTicks.forEach((v) => {
          const y = pad.top + plotH - (v / yMax) * plotH;
          ctx.beginPath();
          ctx.moveTo(pad.left, y);
          ctx.lineTo(width - pad.right, y);
          ctx.stroke();
          ctx.fillText(Visualizations._fmt(v), pad.left - 6, y);
        });

        // Bars
        data.forEach((d, i) => {
          const x = pad.left + gap * (i + 1) + barW * i;
          const fullH = (d.count / yMax) * plotH;
          const h = fullH * progress;
          const y = pad.top + plotH - h;
          const base = portColor(d.port);

          // Gradient top→bottom
          const grad = ctx.createLinearGradient(0, y, 0, pad.top + plotH);
          grad.addColorStop(0, base);
          grad.addColorStop(1, self._alphaColor(base, 0.25));

          ctx.fillStyle = grad;
          self._roundRect(ctx, x, y, barW, h, 3);
          ctx.fill();

          // X label: port + service
          ctx.save();
          ctx.translate(x + barW / 2, pad.top + plotH + 6);
          ctx.rotate(Math.PI / 5);
          ctx.fillStyle = Visualizations.TEXT_COLOR;
          ctx.font = Visualizations.FONT_SMALL;
          ctx.textAlign = 'left';
          ctx.textBaseline = 'top';
          const label = d.serviceName ? `${d.port} ${d.serviceName}` : `${d.port}`;
          ctx.fillText(label, 0, 0);
          ctx.restore();
        });
      };

      const duration = 700;
      const start = performance.now();
      const entry = this._active.get(canvasId) || {};

      const tick = (now) => {
        const t = Math.min(1, (now - start) / duration);
        drawFrame(Visualizations._ease(t));
        if (t < 1) {
          entry.animId = requestAnimationFrame(tick);
        }
      };
      entry.animId = requestAnimationFrame(tick);
      this._active.set(canvasId, entry);
    };

    render();
    this._registerResize(canvasId, render);
  }

  // ═══════════════════════════════════════════════════════════════════
  //  5.  PACKET SIZES – Histogram
  // ═══════════════════════════════════════════════════════════════════

  /**
   * @param {string}        canvasId
   * @param {Array<number>} sizeData — raw packet sizes in bytes
   */
  renderPacketSizes(canvasId, sizeData) {
    this._cleanup(canvasId);
    const self = this;

    const render = () => {
      self._cleanup(canvasId);
      const { canvas, ctx, width, height } = self._initCanvas(canvasId);

      const buckets = Visualizations.SIZE_BUCKETS;
      const labels = Visualizations.SIZE_LABELS;
      const counts = new Array(buckets.length).fill(0);

      (sizeData || []).forEach((sz) => {
        for (let b = 0; b < buckets.length; b++) {
          const lowerBound = b === 0 ? 0 : buckets[b - 1] + 1;
          if (sz <= buckets[b] && sz >= lowerBound) {
            counts[b]++;
            break;
          }
          // Catch anything above last finite bucket
          if (b === buckets.length - 1) {
            counts[b]++;
          }
        }
      });

      const pad = { top: 16, right: 16, bottom: 40, left: 52 };
      const plotW = width - pad.left - pad.right;
      const plotH = height - pad.top - pad.bottom;
      const n = counts.length;
      const barW = (plotW / n) * 0.72;
      const gap = (plotW - barW * n) / (n + 1);
      const maxVal = Math.max(...counts, 1);
      const yTicks = self._niceAxisTicks(maxVal);
      const yMax = yTicks[yTicks.length - 1] || 1;

      const drawFrame = (progress) => {
        ctx.clearRect(0, 0, width, height);

        // Grid
        ctx.strokeStyle = Visualizations.GRID_COLOR;
        ctx.lineWidth = 1;
        ctx.font = Visualizations.FONT_SMALL;
        ctx.fillStyle = Visualizations.TEXT_COLOR;
        ctx.textAlign = 'right';
        ctx.textBaseline = 'middle';

        yTicks.forEach((v) => {
          const y = pad.top + plotH - (v / yMax) * plotH;
          ctx.beginPath();
          ctx.moveTo(pad.left, y);
          ctx.lineTo(width - pad.right, y);
          ctx.stroke();
          ctx.fillText(Visualizations._fmt(v), pad.left - 6, y);
        });

        counts.forEach((c, i) => {
          const x = pad.left + gap * (i + 1) + barW * i;
          const fullH = (c / yMax) * plotH;
          const h = fullH * progress;
          const y = pad.top + plotH - h;
          const color = Visualizations._color(i);

          const grad = ctx.createLinearGradient(0, y, 0, pad.top + plotH);
          grad.addColorStop(0, color);
          grad.addColorStop(1, self._alphaColor(color, 0.18));

          ctx.fillStyle = grad;
          self._roundRect(ctx, x, y, barW, h, 3);
          ctx.fill();

          // Bucket label
          ctx.fillStyle = Visualizations.TEXT_COLOR;
          ctx.font = Visualizations.FONT_SMALL;
          ctx.textAlign = 'center';
          ctx.textBaseline = 'top';
          ctx.fillText(labels[i], x + barW / 2, pad.top + plotH + 8);

          // Count above bar
          if (progress > 0.8 && c > 0) {
            ctx.font = Visualizations.FONT_SMALL;
            ctx.textBaseline = 'bottom';
            ctx.fillText(Visualizations._fmt(c), x + barW / 2, y - 4);
          }
        });
      };

      const duration = 700;
      const start = performance.now();
      const entry = this._active.get(canvasId) || {};

      const tick = (now) => {
        const t = Math.min(1, (now - start) / duration);
        drawFrame(Visualizations._ease(t));
        if (t < 1) {
          entry.animId = requestAnimationFrame(tick);
        }
      };
      entry.animId = requestAnimationFrame(tick);
      this._active.set(canvasId, entry);
    };

    render();
    this._registerResize(canvasId, render);
  }

  // ═══════════════════════════════════════════════════════════════════
  //  DATA PREPARATION UTILITIES
  // ═══════════════════════════════════════════════════════════════════

  /**
   * Bin decoded packets by time interval.
   *
   * @param {Array<Object>} packets — each must have a numeric `timestamp` (epoch ms)
   * @param {number}        [intervalMs=1000] — bin width in milliseconds
   * @returns {Array<{timestamp:number, count:number}>}
   */
  prepareTimelineData(packets, intervalMs = 1000) {
    if (!packets || packets.length === 0) return [];

    const sorted = [...packets].sort((a, b) => a.timestamp - b.timestamp);
    const minT = sorted[0].timestamp;
    const maxT = sorted[sorted.length - 1].timestamp;

    const bins = new Map();
    // Pre-fill so there are no gaps
    for (let t = Math.floor(minT / intervalMs) * intervalMs; t <= maxT; t += intervalMs) {
      bins.set(t, 0);
    }
    sorted.forEach((p) => {
      const key = Math.floor(p.timestamp / intervalMs) * intervalMs;
      bins.set(key, (bins.get(key) || 0) + 1);
    });

    return Array.from(bins.entries())
      .sort((a, b) => a[0] - b[0])
      .map(([timestamp, count]) => ({ timestamp, count }));
  }

  /**
   * Count packets per protocol.
   *
   * @param {Array<Object>} packets — each should have a `protocol` string field
   * @returns {Object} e.g. { TCP: 150, UDP: 80, … }
   */
  prepareProtocolData(packets) {
    const counts = {};
    (packets || []).forEach((p) => {
      const proto = (p.protocol || 'Other').toUpperCase();
      counts[proto] = (counts[proto] || 0) + 1;
    });
    return counts;
  }

  /**
   * Aggregate packets by source IP.
   *
   * @param {Array<Object>} packets — each should have `srcIp`, `length` (bytes)
   * @returns {Array<{ip:string, packetCount:number, byteCount:number}>} sorted desc
   */
  prepareTopTalkers(packets) {
    const map = {};
    (packets || []).forEach((p) => {
      const ip = p.srcIP || p.srcIp || p.src_ip || 'unknown';
      if (!map[ip]) map[ip] = { ip, packetCount: 0, byteCount: 0 };
      map[ip].packetCount++;
      map[ip].byteCount += (p.rawLength || p.length || p.size || 0);
    });
    return Object.values(map).sort((a, b) => b.packetCount - a.packetCount);
  }

  /**
   * Aggregate packets by destination port.
   *
   * @param {Array<Object>} packets — each should have `dstPort` and optionally `serviceName`
   * @returns {Array<{port:number, count:number, serviceName:string}>} sorted desc
   */
  preparePortData(packets) {
    const map = {};
    const WELL_KNOWN = {
      20: 'FTP-D', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
      53: 'DNS', 67: 'DHCP', 68: 'DHCP', 80: 'HTTP', 110: 'POP3',
      123: 'NTP', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB', 993: 'IMAPS',
      995: 'POP3S', 3306: 'MySQL', 3389: 'RDP', 5432: 'PgSQL',
      6379: 'Redis', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt', 27017: 'Mongo',
    };

    (packets || []).forEach((p) => {
      const port = p.dstPort || p.dst_port || p.destPort;
      if (port == null) return;
      if (!map[port]) {
        map[port] = {
          port: Number(port),
          count: 0,
          serviceName: p.serviceName || WELL_KNOWN[port] || '',
        };
      }
      map[port].count++;
    });
    return Object.values(map).sort((a, b) => b.count - a.count);
  }

  // ─── Private drawing utilities ─────────────────────────────────────

  /**
   * Draw a rounded rectangle path (does NOT fill/stroke).
   */
  _roundRect(ctx, x, y, w, h, r) {
    if (h < 0) { y += h; h = -h; }
    r = Math.min(r, w / 2, h / 2);
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.lineTo(x + w - r, y);
    ctx.arcTo(x + w, y, x + w, y + r, r);
    ctx.lineTo(x + w, y + h - r);
    ctx.arcTo(x + w, y + h, x + w - r, y + h, r);
    ctx.lineTo(x + r, y + h);
    ctx.arcTo(x, y + h, x, y + h - r, r);
    ctx.lineTo(x, y + r);
    ctx.arcTo(x, y, x + r, y, r);
    ctx.closePath();
  }

  /**
   * Generate nice Y-axis tick values (at most 6 ticks).
   */
  _niceAxisTicks(maxVal) {
    if (maxVal <= 0) return [0];
    const rough = maxVal / 5;
    const pow = Math.pow(10, Math.floor(Math.log10(rough)));
    const nice = [1, 2, 2.5, 5, 10].find((n) => n * pow >= rough) * pow;
    const ticks = [];
    for (let v = 0; v <= maxVal + nice * 0.5; v += nice) {
      ticks.push(Math.round(v));
      if (ticks.length >= 7) break;
    }
    // Ensure final tick ≥ maxVal
    if (ticks[ticks.length - 1] < maxVal) {
      ticks.push(ticks[ticks.length - 1] + Math.round(nice));
    }
    return ticks;
  }

  /**
   * Format epoch-ms timestamp to HH:MM:SS.
   */
  _formatTime(ts) {
    const d = new Date(typeof ts === 'number' ? ts : Date.parse(ts));
    if (isNaN(d.getTime())) return String(ts);
    const hh = String(d.getHours()).padStart(2, '0');
    const mm = String(d.getMinutes()).padStart(2, '0');
    const ss = String(d.getSeconds()).padStart(2, '0');
    return `${hh}:${mm}:${ss}`;
  }

  /**
   * Format bytes to human-readable (KB, MB, GB).
   */
  _fmtBytes(b) {
    if (b == null) return '0 B';
    if (b < 1024) return `${b} B`;
    if (b < 1048576) return `${(b / 1024).toFixed(1)} KB`;
    if (b < 1073741824) return `${(b / 1048576).toFixed(1)} MB`;
    return `${(b / 1073741824).toFixed(2)} GB`;
  }

  /**
   * Return a hex color with alpha as an rgba() string.
   */
  _alphaColor(hex, alpha) {
    const r = parseInt(hex.slice(1, 3), 16);
    const g = parseInt(hex.slice(3, 5), 16);
    const b = parseInt(hex.slice(5, 7), 16);
    return `rgba(${r},${g},${b},${alpha})`;
  }

  /**
   * Convert an array of {x, y} points into Catmull-Rom → cubic Bézier
   * control-point objects for smooth curves.
   *
   * @param {Array<{x:number, y:number}>} pts — at least 2 points
   * @returns {Array<{cp1x, cp1y, cp2x, cp2y, x, y}>}
   */
  _catmullToBezier(pts) {
    if (pts.length < 2) return [];
    const tension = 0.3;
    const result = [];

    for (let i = 1; i < pts.length; i++) {
      const p0 = pts[Math.max(0, i - 2)];
      const p1 = pts[i - 1];
      const p2 = pts[i];
      const p3 = pts[Math.min(pts.length - 1, i + 1)];

      const cp1x = p1.x + ((p2.x - p0.x) * tension);
      const cp1y = p1.y + ((p2.y - p0.y) * tension);
      const cp2x = p2.x - ((p3.x - p1.x) * tension);
      const cp2y = p2.y - ((p3.y - p1.y) * tension);

      result.push({ cp1x, cp1y, cp2x, cp2y, x: p2.x, y: p2.y });
    }
    return result;
  }
}

// ─── Export ────────────────────────────────────────────────────────────
window.Visualizations = Visualizations;
