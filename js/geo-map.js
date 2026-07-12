'use strict';

/**
 * ============================================================================
 *  NetScope — Interactive 3D Globe Visualization
 * ============================================================================
 *  Renders a rotating Earth globe on a <canvas> element with:
 *    • Simplified continent outlines projected onto a 3D sphere
 *    • Mouse-drag rotation (latitude / longitude)
 *    • Scroll-wheel zoom
 *    • Smooth idle auto-rotation
 *    • Pulsing, glowing IP-location dots (cyan = source, magenta = dest)
 *    • Gradient connection arcs between source ↔ destination IPs
 *    • Hover tooltips (IP, country, packet count)
 *    • Atmospheric glow ring and starfield background
 *    • Stats overlay and legend
 *
 *  API:
 *    const map = new GeoMap('canvasId');
 *    map.render(decodedPackets);   // [{srcIP, dstIP, …}, …]
 *    map.destroy();
 * ============================================================================
 */

class GeoMap {

  // ────────────────────────────────────────────────────────────────────────
  //  Construction & Setup
  // ────────────────────────────────────────────────────────────────────────

  constructor(canvasId) {
    this.canvasId = canvasId;
    this.canvas   = document.getElementById(canvasId);
    if (!this.canvas) return;

    this.ctx = this.canvas.getContext('2d');

    // Dimensions (logical px)
    this.width  = 0;
    this.height = 0;
    this.dpr    = window.devicePixelRatio || 1;

    // Globe state
    this.rotLat    = 0.3;        // current latitude  rotation (radians)
    this.rotLng    = -0.3;       // current longitude rotation (radians)
    this.baseRadius = 0;         // calculated in resize()
    this.zoomScale  = 1.0;      // multiplied with baseRadius
    this.zoomMin    = 0.5;
    this.zoomMax    = 3.0;

    // Interaction state
    this.isDragging  = false;
    this.dragStartX  = 0;
    this.dragStartY  = 0;
    this.dragStartLat = 0;
    this.dragStartLng = 0;
    this.lastInteraction = 0;   // timestamp of last drag/scroll
    this.autoRotateSpeed = 0.003; // radians per frame (~0.17°)

    // Inertia / momentum rotation
    this.velocityLng = 0;
    this.velocityLat = 0;
    this.lastDragX   = 0;
    this.lastDragY   = 0;
    this.lastDragTime = 0;
    this.friction    = 0.95;     // velocity decay per frame

    // Animation
    this.animFrame   = null;
    this.frameTime   = 0;        // incremented each frame for pulse effects

    // Data
    this.ipPoints    = [];       // processed IP location objects
    this.connections = [];       // processed connection arc objects
    this.hoverPoint  = null;
    this.stats       = { publicCount: 0, privateCount: 0, regionCount: 0 };

    // Mouse position (logical px relative to canvas)
    this.mouseX = -1;
    this.mouseY = -1;

    // Generate starfield once
    this.stars = this._generateStars(200);

    // Continent polygon data ([lat, lng] arrays in degrees)
    this.continents = this._buildContinentData();

    // Bindable handlers (so we can remove them in destroy())
    this._onResize      = this._handleResize.bind(this);
    this._onMouseDown   = this._handleMouseDown.bind(this);
    this._onMouseMove   = this._handleMouseMove.bind(this);
    this._onMouseUp     = this._handleMouseUp.bind(this);
    this._onMouseLeave  = this._handleMouseLeave.bind(this);
    this._onWheel       = this._handleWheel.bind(this);
    this._onTouchStart  = this._handleTouchStart.bind(this);
    this._onTouchMove   = this._handleTouchMove.bind(this);
    this._onTouchEnd    = this._handleTouchEnd.bind(this);

    // Attach listeners
    window.addEventListener('resize', this._onResize);
    this.canvas.addEventListener('mousedown',  this._onMouseDown);
    this.canvas.addEventListener('mousemove',  this._onMouseMove);
    this.canvas.addEventListener('mouseup',    this._onMouseUp);
    this.canvas.addEventListener('mouseleave', this._onMouseLeave);
    this.canvas.addEventListener('wheel',      this._onWheel, { passive: false });
    // Touch / trackpad support
    this.canvas.addEventListener('touchstart', this._onTouchStart, { passive: false });
    this.canvas.addEventListener('touchmove',  this._onTouchMove,  { passive: false });
    this.canvas.addEventListener('touchend',   this._onTouchEnd);

    // Initial sizing
    this._handleResize();

    // Start render loop
    this._loop();
  }

  // ────────────────────────────────────────────────────────────────────────
  //  Public API
  // ────────────────────────────────────────────────────────────────────────

  /**
   * Process an array of decoded packets and update the visualization.
   * Each packet should have at minimum { srcIP: string, dstIP: string }.
   * Returns summary stats: { publicIPs, privateIPs, regions }.
   */
  render(packets) {
    if (!this.canvas) return { publicIPs: [], privateIPs: [], regions: [] };

    const publicIPs  = new Map();   // ip → data object
    const privateIPs = new Set();
    const regions    = new Set();
    const connMap    = new Map();    // "srcIP→dstIP" → { src, dst, count }

    (packets || []).forEach(pkt => {
      if (!pkt.srcIP || !pkt.dstIP) return;

      // Process each endpoint
      [pkt.srcIP, pkt.dstIP].forEach(ip => {
        const isSrc = (ip === pkt.srcIP);
        const geo   = this.ipToLatLng(ip);

        if (geo.isPrivate) {
          privateIPs.add(ip);
          return;
        }

        if (!publicIPs.has(ip)) {
          publicIPs.set(ip, {
            ip,
            lat:      geo.lat,
            lng:      geo.lng,
            country:  geo.country,
            packets:  0,
            isSource: false,
            isDest:   false,
          });
          regions.add(geo.country);
        }

        const entry = publicIPs.get(ip);
        entry.packets++;
        if (isSrc) entry.isSource = true;
        else       entry.isDest   = true;
      });

      // Track connections between two public IPs
      const srcGeo = this.ipToLatLng(pkt.srcIP);
      const dstGeo = this.ipToLatLng(pkt.dstIP);
      if (!srcGeo.isPrivate && !dstGeo.isPrivate) {
        const key = `${pkt.srcIP}→${pkt.dstIP}`;
        if (!connMap.has(key)) {
          connMap.set(key, {
            srcLat: srcGeo.lat, srcLng: srcGeo.lng,
            dstLat: dstGeo.lat, dstLng: dstGeo.lng,
            count: 0,
          });
        }
        connMap.get(key).count++;
      }
    });

    // Find max packet count for dot sizing
    let maxPkts = 1;
    publicIPs.forEach(p => { if (p.packets > maxPkts) maxPkts = p.packets; });

    // Build ipPoints array with computed radii
    this.ipPoints = Array.from(publicIPs.values()).map(p => ({
      ...p,
      // radius in logical px (4–8 based on packet count)
      radius: 4 + 4 * Math.sqrt(p.packets / maxPkts),
    }));

    // Build connections array
    this.connections = Array.from(connMap.values());

    // Stats
    this.stats = {
      publicCount:  publicIPs.size,
      privateCount: privateIPs.size,
      regionCount:  regions.size,
    };

    return {
      publicIPs: Array.from(publicIPs.keys()),
      privateIPs: Array.from(privateIPs),
      regions:    Array.from(regions),
    };
  }

  /** Clean up all listeners and cancel the animation loop. */
  destroy() {
    if (this.animFrame) {
      cancelAnimationFrame(this.animFrame);
      this.animFrame = null;
    }
    window.removeEventListener('resize', this._onResize);
    if (this.canvas) {
      this.canvas.removeEventListener('mousedown',  this._onMouseDown);
      this.canvas.removeEventListener('mousemove',  this._onMouseMove);
      this.canvas.removeEventListener('mouseup',    this._onMouseUp);
      this.canvas.removeEventListener('mouseleave', this._onMouseLeave);
      this.canvas.removeEventListener('wheel',      this._onWheel);
      this.canvas.removeEventListener('touchstart', this._onTouchStart);
      this.canvas.removeEventListener('touchmove',  this._onTouchMove);
      this.canvas.removeEventListener('touchend',   this._onTouchEnd);
    }
  }

  // ────────────────────────────────────────────────────────────────────────
  //  IP → LatLng Geolocation (deterministic hash-based)
  // ────────────────────────────────────────────────────────────────────────

  /**
   * Map an IP string to approximate geographic coordinates.
   * Private / reserved IPs return { isPrivate: true }.
   * Public IPs are placed using first-octet region mapping + hash jitter.
   *
   * @param {string} ip  IPv4 dotted-quad string
   * @returns {{ lat: number, lng: number, country: string, isPrivate: boolean }}
   */
  ipToLatLng(ip) {
    if (!ip || typeof ip !== 'string') return { lat: 0, lng: 0, country: 'Unknown', isPrivate: true };

    const parts = ip.split('.');
    if (parts.length !== 4) return { lat: 0, lng: 0, country: 'Unknown', isPrivate: true };

    const octets = parts.map(s => parseInt(s, 10));
    const [o1, o2] = octets;

    // ── Private / reserved ranges ──
    if (o1 === 10)                              return { lat: 0, lng: 0, country: 'Private', isPrivate: true };
    if (o1 === 172 && o2 >= 16 && o2 <= 31)     return { lat: 0, lng: 0, country: 'Private', isPrivate: true };
    if (o1 === 192 && o2 === 168)               return { lat: 0, lng: 0, country: 'Private', isPrivate: true };
    if (o1 === 127)                             return { lat: 0, lng: 0, country: 'Loopback', isPrivate: true };
    if (o1 === 0)                               return { lat: 0, lng: 0, country: 'Reserved', isPrivate: true };
    if (o1 >= 224)                              return { lat: 0, lng: 0, country: 'Multicast/Reserved', isPrivate: true };
    if (o1 === 169 && o2 === 254)               return { lat: 0, lng: 0, country: 'Link-Local', isPrivate: true };

    // ── Deterministic hash from the full IP string ──
    let hash = 0;
    for (let i = 0; i < ip.length; i++) {
      hash = ((hash << 5) - hash + ip.charCodeAt(i)) | 0;
    }
    const jitterLat = ((hash & 0xfff) / 0xfff) * 10 - 5;            // ±5°
    const jitterLng = (((hash >>> 12) & 0xfff) / 0xfff) * 14 - 7;   // ±7°

    // ── First-octet → rough region mapping ──
    //    These ranges are very approximate but give a visually reasonable spread.
    let lat, lng, country;

    if (o1 <= 15) {
      // ARIN legacy – US East Coast
      lat = 39; lng = -77; country = 'United States';
    } else if (o1 <= 30) {
      // US / Canada
      lat = 43; lng = -95; country = 'United States';
    } else if (o1 <= 50) {
      // US West / various
      lat = 37; lng = -122; country = 'United States';
    } else if (o1 <= 60) {
      // Japan / APNIC
      lat = 36; lng = 140; country = 'Japan';
    } else if (o1 <= 70) {
      // APNIC – China / Southeast Asia
      lat = 32; lng = 117; country = 'China';
    } else if (o1 <= 80) {
      // RIPE – Western Europe
      lat = 50; lng = 8; country = 'Germany';
    } else if (o1 <= 90) {
      // RIPE – Northern Europe
      lat = 59; lng = 18; country = 'Sweden';
    } else if (o1 <= 100) {
      // RIPE – UK / Ireland
      lat = 52; lng = -1; country = 'United Kingdom';
    } else if (o1 <= 110) {
      // APNIC – India / South Asia
      lat = 21; lng = 78; country = 'India';
    } else if (o1 <= 120) {
      // APNIC – South Korea / Japan
      lat = 37; lng = 127; country = 'South Korea';
    } else if (o1 <= 130) {
      // APNIC – Australia / NZ
      lat = -28; lng = 134; country = 'Australia';
    } else if (o1 <= 140) {
      // RIPE – France / Southern Europe
      lat = 47; lng = 2; country = 'France';
    } else if (o1 <= 150) {
      // APNIC – Japan / Taiwan
      lat = 35; lng = 137; country = 'Japan';
    } else if (o1 <= 160) {
      // RIPE – Eastern Europe / Russia
      lat = 56; lng = 38; country = 'Russia';
    } else if (o1 <= 170) {
      // ARIN – US / Canada
      lat = 45; lng = -75; country = 'Canada';
    } else if (o1 <= 180) {
      // LACNIC – Brazil
      lat = -15; lng = -47; country = 'Brazil';
    } else if (o1 <= 190) {
      // LACNIC – Mexico / Central America
      lat = 19; lng = -99; country = 'Mexico';
    } else if (o1 <= 200) {
      // AFRINIC – West Africa
      lat = 6; lng = 3; country = 'Nigeria';
    } else if (o1 <= 205) {
      // AFRINIC – Southern Africa
      lat = -26; lng = 28; country = 'South Africa';
    } else if (o1 <= 210) {
      // APNIC – Southeast Asia
      lat = 14; lng = 101; country = 'Thailand';
    } else if (o1 <= 215) {
      // ARIN – US
      lat = 34; lng = -118; country = 'United States';
    } else if (o1 <= 220) {
      // RIPE – Italy / Mediterranean
      lat = 42; lng = 12; country = 'Italy';
    } else if (o1 <= 223) {
      // APNIC – China
      lat = 40; lng = 116; country = 'China';
    } else {
      // Fallback
      lat = 48; lng = 11; country = 'Europe';
    }

    return {
      lat: lat + jitterLat,
      lng: lng + jitterLng,
      country,
      isPrivate: false,
    };
  }

  // ────────────────────────────────────────────────────────────────────────
  //  3D Projection
  // ────────────────────────────────────────────────────────────────────────

  /**
   * Project a geographic point (lat°, lng°) onto 2D canvas coordinates
   * given the current globe rotation. Returns { x, y, z } where z > 0
   * means the point is on the visible hemisphere.
   */
  _project(latDeg, lngDeg) {
    const lat = latDeg * Math.PI / 180;
    const lng = lngDeg * Math.PI / 180;
    const R   = this.baseRadius * this.zoomScale;

    const cosLat = Math.cos(lat);
    const sinLat = Math.sin(lat);
    const cosLng = Math.cos(lng - this.rotLng);
    const sinLng = Math.sin(lng - this.rotLng);
    const cosRot = Math.cos(this.rotLat);
    const sinRot = Math.sin(this.rotLat);

    const x = R * cosLat * sinLng;
    const y = R * (sinLat * cosRot - cosLat * sinRot * cosLng);
    const z = R * (sinLat * sinRot + cosLat * cosRot * cosLng);

    return {
      x: this.width  / 2 + x,
      y: this.height / 2 - y,
      z,
    };
  }

  // ────────────────────────────────────────────────────────────────────────
  //  Starfield
  // ────────────────────────────────────────────────────────────────────────

  _generateStars(count) {
    const stars = [];
    for (let i = 0; i < count; i++) {
      stars.push({
        x: Math.random(),                   // 0–1 fraction of width
        y: Math.random(),                   // 0–1 fraction of height
        brightness: 0.3 + Math.random() * 0.7,
        size: 0.5 + Math.random() * 1.5,
      });
    }
    return stars;
  }

  // ────────────────────────────────────────────────────────────────────────
  //  Continent Data — Simplified Polygon Outlines
  // ────────────────────────────────────────────────────────────────────────

  _buildContinentData() {
    return [
      // ── North America ──
      { name: 'North America', path: [
        [60, -140], [64, -168], [70, -162], [72, -157], [71, -140],
        [70, -120], [64, -100], [60, -95], [55, -80], [50, -65],
        [47, -53], [44, -60], [43, -65], [41, -70], [30, -82],
        [26, -80], [25, -82], [20, -87], [15, -88], [15, -92],
        [18, -105], [22, -106], [30, -114], [32, -117], [38, -123],
        [43, -124], [48, -124], [55, -130], [58, -137], [60, -140],
      ]},
      // ── South America ──
      { name: 'South America', path: [
        [12, -72], [10, -67], [8, -60], [6, -55], [2, -50],
        [-2, -44], [-5, -35], [-10, -37], [-15, -39], [-20, -40],
        [-23, -43], [-28, -48], [-33, -52], [-38, -57], [-42, -63],
        [-46, -67], [-50, -70], [-53, -72], [-55, -68], [-53, -72],
        [-50, -75], [-45, -73], [-40, -73], [-35, -72], [-30, -71],
        [-25, -70], [-18, -70], [-15, -75], [-10, -77], [-5, -80],
        [0, -78], [5, -77], [8, -73], [12, -72],
      ]},
      // ── Europe ──
      { name: 'Europe', path: [
        [36, -9], [37, -5], [38, -1], [39, 3], [43, 5],
        [46, 3], [48, -4], [49, -1], [51, 2], [52, 5],
        [54, 8], [56, 9], [58, 12], [60, 18], [62, 20],
        [65, 25], [68, 28], [70, 30], [70, 40], [67, 42],
        [62, 40], [56, 38], [52, 36], [48, 38], [46, 40],
        [44, 40], [42, 42], [40, 30], [38, 24], [36, 22],
        [35, 14], [38, 13], [40, 18], [42, 14], [44, 12],
        [44, 8], [43, 6], [42, 3], [40, 0], [38, -3],
        [37, -7], [36, -9],
      ]},
      // ── Africa ──
      { name: 'Africa', path: [
        [37, -2], [37, 10], [33, 12], [32, 25], [31, 32],
        [28, 33], [22, 37], [15, 42], [12, 44], [10, 50],
        [5, 48], [0, 42], [-5, 40], [-10, 40], [-15, 35],
        [-20, 35], [-25, 33], [-30, 30], [-34, 26], [-35, 20],
        [-33, 18], [-30, 16], [-25, 15], [-18, 12], [-12, 14],
        [-6, 12], [0, 10], [5, 5], [5, 0], [5, -5],
        [10, -15], [15, -17], [20, -17], [25, -15], [28, -13],
        [30, -10], [33, -5], [35, -2], [37, -2],
      ]},
      // ── Asia ──
      { name: 'Asia', path: [
        [70, 40], [72, 55], [73, 70], [72, 85], [70, 100],
        [68, 120], [66, 140], [64, 160], [62, 170], [58, 165],
        [55, 155], [52, 140], [48, 135], [44, 133], [40, 130],
        [36, 127], [35, 130], [34, 132], [32, 131], [30, 122],
        [25, 120], [22, 115], [20, 108], [18, 107], [15, 108],
        [10, 106], [5, 104], [1, 103], [-5, 107], [-8, 115],
        [-8, 120], [-5, 120], [0, 118], [3, 117], [5, 119],
        [7, 117], [10, 116], [15, 120], [20, 122], [25, 122],
        [22, 114], [18, 100], [20, 97], [22, 90], [24, 89],
        [26, 85], [28, 85], [30, 80], [28, 70], [25, 63],
        [22, 60], [25, 55], [28, 50], [32, 48], [35, 45],
        [37, 40], [40, 42], [42, 42], [44, 40], [46, 40],
        [48, 38], [52, 36], [56, 38], [62, 40], [67, 42],
        [70, 40],
      ]},
      // ── Australia / Oceania ──
      { name: 'Australia', path: [
        [-12, 130], [-12, 136], [-14, 136], [-15, 140],
        [-18, 146], [-20, 149], [-24, 153], [-28, 154],
        [-33, 152], [-37, 150], [-39, 146], [-38, 143],
        [-35, 137], [-34, 135], [-32, 132], [-32, 127],
        [-34, 121], [-34, 115], [-30, 115], [-25, 113],
        [-22, 114], [-20, 119], [-16, 123], [-14, 127],
        [-12, 130],
      ]},
      // ── Antarctica (southern coastline approximation) ──
      { name: 'Antarctica', path: [
        [-65, -60], [-70, -55], [-72, -40], [-70, -20],
        [-68, 0],   [-70, 20],  [-68, 40],  [-70, 60],
        [-72, 80],  [-70, 100], [-68, 120], [-70, 140],
        [-72, 160], [-75, 180], [-75, -180],[-72, -160],
        [-70, -140],[-68, -120],[-70, -100],[-68, -80],
        [-65, -60],
      ]},
    ];
  }

  // ────────────────────────────────────────────────────────────────────────
  //  Resize Handling
  // ────────────────────────────────────────────────────────────────────────

  _handleResize() {
    if (!this.canvas || !this.canvas.parentElement) return;

    const rect  = this.canvas.parentElement.getBoundingClientRect();
    this.width  = rect.width  || 800;
    this.height = rect.height || 400;
    this.dpr    = window.devicePixelRatio || 1;

    this.canvas.width  = this.width  * this.dpr;
    this.canvas.height = this.height * this.dpr;
    this.canvas.style.width  = `${this.width}px`;
    this.canvas.style.height = `${this.height}px`;

    // Base globe radius: 80% of the smaller dimension / 2
    this.baseRadius = Math.min(this.width, this.height) * 0.40;
  }

  // ────────────────────────────────────────────────────────────────────────
  //  Interaction Handlers
  // ────────────────────────────────────────────────────────────────────────

  _handleMouseDown(e) {
    this.isDragging   = true;
    this.velocityLng  = 0;
    this.velocityLat  = 0;
    this.dragStartX   = e.clientX;
    this.dragStartY   = e.clientY;
    this.lastDragX    = e.clientX;
    this.lastDragY    = e.clientY;
    this.lastDragTime = performance.now();
    this.dragStartLng = this.rotLng;
    this.dragStartLat = this.rotLat;
    this.lastInteraction = performance.now();
    this.canvas.style.cursor = 'grabbing';
  }

  _handleMouseMove(e) {
    const rect = this.canvas.getBoundingClientRect();
    this.mouseX = e.clientX - rect.left;
    this.mouseY = e.clientY - rect.top;

    if (this.isDragging) {
      const now = performance.now();
      const dt  = Math.max(1, now - this.lastDragTime);
      const dx  = e.clientX - this.dragStartX;
      const dy  = e.clientY - this.dragStartY;
      const R   = this.baseRadius * this.zoomScale;

      const sensitivity = 1.0 / R;
      this.rotLng = this.dragStartLng + dx * sensitivity;
      this.rotLat = this.dragStartLat + dy * sensitivity;
      this.rotLat = Math.max(-Math.PI / 2, Math.min(Math.PI / 2, this.rotLat));

      // Track velocity for inertia
      this.velocityLng = (e.clientX - this.lastDragX) * sensitivity / dt * 16;
      this.velocityLat = (e.clientY - this.lastDragY) * sensitivity / dt * 16;
      this.lastDragX = e.clientX;
      this.lastDragY = e.clientY;
      this.lastDragTime = now;
      this.lastInteraction = now;
    }
  }

  _handleMouseUp() {
    this.isDragging = false;
    this.lastInteraction = performance.now();
    this.canvas.style.cursor = 'grab';
  }

  _handleMouseLeave() {
    this.isDragging = false;
    this.mouseX = -1;
    this.mouseY = -1;
    this.hoverPoint = null;
    this.canvas.style.cursor = 'default';
  }

  _handleWheel(e) {
    e.preventDefault();
    // Distinguish trackpad pinch (ctrlKey) from scroll
    if (e.ctrlKey) {
      // Pinch-to-zoom on trackpad
      const delta = -e.deltaY * 0.01;
      this.zoomScale = Math.max(this.zoomMin, Math.min(this.zoomMax, this.zoomScale + delta));
    } else {
      // Two-finger scroll on trackpad → rotate the globe
      const R = this.baseRadius * this.zoomScale;
      const sensitivity = 1.2 / R;
      this.rotLng -= e.deltaX * sensitivity;
      this.rotLat += e.deltaY * sensitivity;
      this.rotLat = Math.max(-Math.PI / 2, Math.min(Math.PI / 2, this.rotLat));
    }
    this.lastInteraction = performance.now();
  }

  // ── Touch event handlers (for mobile & trackpad gestures) ──

  _handleTouchStart(e) {
    e.preventDefault();
    if (e.touches.length === 1) {
      const t = e.touches[0];
      this.isDragging   = true;
      this.velocityLng  = 0;
      this.velocityLat  = 0;
      this.dragStartX   = t.clientX;
      this.dragStartY   = t.clientY;
      this.lastDragX    = t.clientX;
      this.lastDragY    = t.clientY;
      this.lastDragTime = performance.now();
      this.dragStartLng = this.rotLng;
      this.dragStartLat = this.rotLat;
      this.lastInteraction = performance.now();
    } else if (e.touches.length === 2) {
      // Pinch-to-zoom: store initial distance
      this._pinchStartDist = this._getTouchDist(e.touches);
      this._pinchStartZoom = this.zoomScale;
    }
  }

  _handleTouchMove(e) {
    e.preventDefault();
    if (e.touches.length === 1 && this.isDragging) {
      const t   = e.touches[0];
      const now = performance.now();
      const dt  = Math.max(1, now - this.lastDragTime);
      const dx  = t.clientX - this.dragStartX;
      const dy  = t.clientY - this.dragStartY;
      const R   = this.baseRadius * this.zoomScale;
      const sensitivity = 1.0 / R;

      this.rotLng = this.dragStartLng + dx * sensitivity;
      this.rotLat = this.dragStartLat + dy * sensitivity;
      this.rotLat = Math.max(-Math.PI / 2, Math.min(Math.PI / 2, this.rotLat));

      this.velocityLng = (t.clientX - this.lastDragX) * sensitivity / dt * 16;
      this.velocityLat = (t.clientY - this.lastDragY) * sensitivity / dt * 16;
      this.lastDragX = t.clientX;
      this.lastDragY = t.clientY;
      this.lastDragTime = now;
      this.lastInteraction = now;
    } else if (e.touches.length === 2 && this._pinchStartDist) {
      const dist = this._getTouchDist(e.touches);
      const scale = dist / this._pinchStartDist;
      this.zoomScale = Math.max(this.zoomMin, Math.min(this.zoomMax, this._pinchStartZoom * scale));
      this.lastInteraction = performance.now();
    }
  }

  _handleTouchEnd(e) {
    if (e.touches.length === 0) {
      this.isDragging = false;
      this._pinchStartDist = null;
      this.lastInteraction = performance.now();
    } else if (e.touches.length === 1) {
      // Went from 2 fingers to 1 — restart single-finger drag
      this._pinchStartDist = null;
      const t = e.touches[0];
      this.dragStartX   = t.clientX;
      this.dragStartY   = t.clientY;
      this.lastDragX    = t.clientX;
      this.lastDragY    = t.clientY;
      this.lastDragTime = performance.now();
      this.dragStartLng = this.rotLng;
      this.dragStartLat = this.rotLat;
    }
  }

  _getTouchDist(touches) {
    const dx = touches[0].clientX - touches[1].clientX;
    const dy = touches[0].clientY - touches[1].clientY;
    return Math.sqrt(dx * dx + dy * dy);
  }

  // ────────────────────────────────────────────────────────────────────────
  //  Animation Loop
  // ────────────────────────────────────────────────────────────────────────

  _loop() {
    this.frameTime++;

    const now = performance.now();
    const timeSinceInteraction = now - this.lastInteraction;

    if (!this.isDragging) {
      // Apply inertia from last drag
      if (Math.abs(this.velocityLng) > 0.0001 || Math.abs(this.velocityLat) > 0.0001) {
        this.rotLng += this.velocityLng;
        this.rotLat += this.velocityLat;
        this.rotLat = Math.max(-Math.PI / 2, Math.min(Math.PI / 2, this.rotLat));
        this.velocityLng *= this.friction;
        this.velocityLat *= this.friction;
        // Keep lastInteraction fresh while inertia is active
        if (Math.abs(this.velocityLng) > 0.0005) {
          this.lastInteraction = now;
        }
      }

      // Auto-rotate when fully idle (2s after last interaction)
      if (timeSinceInteraction > 2000) {
        // Smooth ramp-up of auto-rotation
        const ramp = Math.min(1, (timeSinceInteraction - 2000) / 1000);
        this.rotLng += this.autoRotateSpeed * ramp;
      }
    }

    this._draw();
    this.animFrame = requestAnimationFrame(() => this._loop());
  }

  // ────────────────────────────────────────────────────────────────────────
  //  Main Draw Routine
  // ────────────────────────────────────────────────────────────────────────

  _draw() {
    const ctx = this.ctx;
    if (!ctx) return;

    const W = this.width;
    const H = this.height;
    const R = this.baseRadius * this.zoomScale;

    // Apply HiDPI scaling
    ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);

    // ── Background ──
    ctx.fillStyle = '#0a0e17';
    ctx.fillRect(0, 0, W, H);

    // ── Stars ──
    this.stars.forEach(s => {
      // Gentle twinkle
      const flicker = 0.7 + 0.3 * Math.sin(this.frameTime * 0.02 + s.x * 100);
      const alpha = s.brightness * flicker;
      ctx.fillStyle = `rgba(200, 210, 255, ${alpha.toFixed(2)})`;
      ctx.fillRect(s.x * W, s.y * H, s.size, s.size);
    });

    const cx = W / 2;
    const cy = H / 2;

    // ── Atmosphere Glow (outer ring) ──
    this._drawAtmosphere(ctx, cx, cy, R);

    // ── Globe base (ocean with radial gradient for depth) ──
    ctx.beginPath();
    ctx.arc(cx, cy, R, 0, Math.PI * 2);
    const oceanGrad = ctx.createRadialGradient(
      cx - R * 0.3, cy - R * 0.3, R * 0.1,
      cx, cy, R
    );
    oceanGrad.addColorStop(0, '#0d1f3c');
    oceanGrad.addColorStop(0.5, '#091428');
    oceanGrad.addColorStop(1, '#050d1a');
    ctx.fillStyle = oceanGrad;
    ctx.fill();

    // ── Latitude / Longitude grid ──
    this._drawGrid(ctx, R);

    // ── Continents ──
    this._drawContinents(ctx, R);

    // ── Specular highlight (sunlight reflection on top-left) ──
    const specGrad = ctx.createRadialGradient(
      cx - R * 0.35, cy - R * 0.35, R * 0.05,
      cx - R * 0.15, cy - R * 0.15, R * 0.8
    );
    specGrad.addColorStop(0, 'rgba(180, 220, 255, 0.12)');
    specGrad.addColorStop(0.4, 'rgba(100, 160, 255, 0.04)');
    specGrad.addColorStop(1, 'rgba(0, 0, 0, 0)');
    ctx.beginPath();
    ctx.arc(cx, cy, R, 0, Math.PI * 2);
    ctx.fillStyle = specGrad;
    ctx.fill();

    // ── Shadow terminator (dark gradient on the right side for day/night) ──
    const shadowGrad = ctx.createRadialGradient(
      cx + R * 0.6, cy + R * 0.4, R * 0.1,
      cx + R * 0.3, cy + R * 0.2, R * 1.1
    );
    shadowGrad.addColorStop(0, 'rgba(0, 0, 10, 0.35)');
    shadowGrad.addColorStop(0.6, 'rgba(0, 0, 10, 0.12)');
    shadowGrad.addColorStop(1, 'rgba(0, 0, 0, 0)');
    ctx.beginPath();
    ctx.arc(cx, cy, R, 0, Math.PI * 2);
    ctx.fillStyle = shadowGrad;
    ctx.fill();

    // ── Connection arcs ──
    this._drawConnections(ctx, R);

    // ── IP dots ──
    this._drawIPDots(ctx, R);

    // ── Globe edge ring (crisp border with subtle blue glow) ──
    ctx.beginPath();
    ctx.arc(cx, cy, R, 0, Math.PI * 2);
    ctx.strokeStyle = 'rgba(40, 100, 200, 0.35)';
    ctx.lineWidth = 1.5;
    ctx.stroke();
    // Secondary soft glow ring
    ctx.beginPath();
    ctx.arc(cx, cy, R + 1, 0, Math.PI * 2);
    ctx.strokeStyle = 'rgba(0, 180, 255, 0.08)';
    ctx.lineWidth = 3;
    ctx.stroke();

    // ── Hover tooltip ──
    this._drawTooltip(ctx);

    // ── Stats overlay (top-right) ──
    this._drawStats(ctx, W, H);

    // ── Legend (bottom-left) ──
    this._drawLegend(ctx, H);
  }

  // ────────────────────────────────────────────────────────────────────────
  //  Draw Sub-routines
  // ────────────────────────────────────────────────────────────────────────

  /** Radial atmosphere glow around the globe edge — multi-layered for realism. */
  _drawAtmosphere(ctx, cx, cy, R) {
    // Inner atmosphere rim (bright blue-white)
    const innerR = R * 1.06;
    const inner  = ctx.createRadialGradient(cx, cy, R * 0.97, cx, cy, innerR);
    inner.addColorStop(0,   'rgba(100, 200, 255, 0.15)');
    inner.addColorStop(0.5, 'rgba(60, 160, 255, 0.08)');
    inner.addColorStop(1,   'rgba(30, 100, 255, 0.00)');
    ctx.beginPath();
    ctx.arc(cx, cy, innerR, 0, Math.PI * 2);
    ctx.fillStyle = inner;
    ctx.fill();

    // Outer atmosphere haze (wider, softer cyan)
    const outerR = R * 1.22;
    const outer  = ctx.createRadialGradient(cx, cy, R * 0.98, cx, cy, outerR);
    outer.addColorStop(0,   'rgba(0, 180, 255, 0.08)');
    outer.addColorStop(0.5, 'rgba(0, 140, 255, 0.04)');
    outer.addColorStop(1,   'rgba(0, 100, 200, 0.00)');
    ctx.beginPath();
    ctx.arc(cx, cy, outerR, 0, Math.PI * 2);
    ctx.fillStyle = outer;
    ctx.fill();
  }

  /** Wireframe latitude / longitude grid lines. */
  _drawGrid(ctx, R) {
    ctx.strokeStyle = 'rgba(255, 255, 255, 0.05)';
    ctx.lineWidth = 0.5;

    // Longitude lines (every 30°)
    for (let lng = -180; lng < 180; lng += 30) {
      ctx.beginPath();
      let started = false;
      for (let lat = -90; lat <= 90; lat += 3) {
        const p = this._project(lat, lng);
        if (p.z > 0) {
          if (!started) { ctx.moveTo(p.x, p.y); started = true; }
          else          { ctx.lineTo(p.x, p.y); }
        } else {
          started = false;
        }
      }
      ctx.stroke();
    }

    // Latitude lines (every 30°)
    for (let lat = -60; lat <= 60; lat += 30) {
      ctx.beginPath();
      let started = false;
      for (let lng = -180; lng <= 180; lng += 3) {
        const p = this._project(lat, lng);
        if (p.z > 0) {
          if (!started) { ctx.moveTo(p.x, p.y); started = true; }
          else          { ctx.lineTo(p.x, p.y); }
        } else {
          started = false;
        }
      }
      ctx.stroke();
    }
  }

  /** Filled continent polygons with realistic gradient fills. */
  _drawContinents(ctx) {
    const cx = this.width / 2;
    const cy = this.height / 2;
    const R  = this.baseRadius * this.zoomScale;

    this.continents.forEach(cont => {
      const projected = cont.path.map(([lat, lng]) => this._project(lat, lng));

      ctx.beginPath();
      let started = false;
      let anyVisible = false;
      let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;

      for (let i = 0; i < projected.length; i++) {
        const p = projected[i];
        if (p.z > 0) {
          if (!started) { ctx.moveTo(p.x, p.y); started = true; }
          else          { ctx.lineTo(p.x, p.y); }
          anyVisible = true;
          if (p.x < minX) minX = p.x;
          if (p.y < minY) minY = p.y;
          if (p.x > maxX) maxX = p.x;
          if (p.y > maxY) maxY = p.y;
        } else {
          started = false;
        }
      }

      if (anyVisible) {
        ctx.closePath();

        // Gradient fill: terrain-like shading based on distance from light source
        const landGrad = ctx.createRadialGradient(
          cx - R * 0.3, cy - R * 0.3, R * 0.1,
          cx, cy, R * 1.2
        );
        landGrad.addColorStop(0, '#243a5c');  // lighter near "sunlight"
        landGrad.addColorStop(0.5, '#1a2e4a');
        landGrad.addColorStop(1, '#122038');   // darker in shadow

        ctx.fillStyle   = landGrad;
        ctx.strokeStyle = '#2e5090';
        ctx.lineWidth   = 0.8;
        ctx.lineJoin    = 'round';
        ctx.fill();
        ctx.stroke();

        // Subtle inner coastline glow
        ctx.strokeStyle = 'rgba(60, 140, 220, 0.15)';
        ctx.lineWidth   = 2;
        ctx.stroke();
      }
    });
  }

  /** Curved connection arcs between source and destination IPs. */
  _drawConnections(ctx, R) {
    this.connections.forEach(conn => {
      const pSrc = this._project(conn.srcLat, conn.srcLng);
      const pDst = this._project(conn.dstLat, conn.dstLng);

      // Only draw if at least one endpoint is visible
      if (pSrc.z <= 0 && pDst.z <= 0) return;

      // Compute midpoint by interpolating on the sphere (great-circle midpoint),
      // then lifting it above the surface for a nice arc.
      const midLat = (conn.srcLat + conn.dstLat) / 2;
      const midLng = (conn.srcLng + conn.dstLng) / 2;
      const pMid   = this._project(midLat, midLng);

      // Lift the midpoint outward (away from globe center) for arc height
      const dx = pMid.x - this.width / 2;
      const dy = pMid.y - this.height / 2;
      const dist = Math.sqrt(dx * dx + dy * dy) || 1;
      const liftFactor = 0.25; // how far arcs rise above surface
      const liftPx = R * liftFactor;

      const arcMidX = pMid.x + (dx / dist) * liftPx;
      const arcMidY = pMid.y + (dy / dist) * liftPx;

      // Gradient from cyan (source) to magenta (destination)
      const grad = ctx.createLinearGradient(pSrc.x, pSrc.y, pDst.x, pDst.y);
      grad.addColorStop(0,   'rgba(0, 240, 255, 0.45)');
      grad.addColorStop(1,   'rgba(255, 0, 110, 0.45)');

      ctx.beginPath();
      ctx.moveTo(pSrc.x, pSrc.y);
      ctx.quadraticCurveTo(arcMidX, arcMidY, pDst.x, pDst.y);
      ctx.strokeStyle = grad;
      ctx.lineWidth   = 1.2;
      ctx.stroke();
    });
  }

  /** Pulsing, glowing IP-location dots. */
  _drawIPDots(ctx, R) {
    // Pulse factor oscillates between 0 and 1
    const pulse = 0.5 + 0.5 * Math.sin(this.frameTime * 0.06);

    // Reset hoverPoint each frame; we'll re-detect below
    let newHover = null;

    this.ipPoints.forEach(pt => {
      const p = this._project(pt.lat, pt.lng);
      if (p.z <= 0) return; // behind the globe

      // Determine color: source = cyan, dest = magenta, both = blended
      let baseColor, glowColor;
      if (pt.isSource && !pt.isDest) {
        baseColor = '#00f0ff';
        glowColor = 'rgba(0, 240, 255,';
      } else if (!pt.isSource && pt.isDest) {
        baseColor = '#ff006e';
        glowColor = 'rgba(255, 0, 110,';
      } else {
        // Both source and destination — use a purple blend
        baseColor = '#b040ff';
        glowColor = 'rgba(176, 64, 255,';
      }

      const dotR = pt.radius;
      const glowR = dotR * (2.5 + pulse * 1.0);

      // Outer glow
      const grad = ctx.createRadialGradient(p.x, p.y, dotR * 0.5, p.x, p.y, glowR);
      grad.addColorStop(0, `${glowColor} 0.35)`);
      grad.addColorStop(1, `${glowColor} 0.00)`);
      ctx.beginPath();
      ctx.arc(p.x, p.y, glowR, 0, Math.PI * 2);
      ctx.fillStyle = grad;
      ctx.fill();

      // Inner dot
      ctx.beginPath();
      ctx.arc(p.x, p.y, dotR, 0, Math.PI * 2);
      ctx.fillStyle = baseColor;
      ctx.fill();

      // Bright center highlight
      ctx.beginPath();
      ctx.arc(p.x, p.y, dotR * 0.45, 0, Math.PI * 2);
      ctx.fillStyle = 'rgba(255, 255, 255, 0.6)';
      ctx.fill();

      // Hit-test for hover
      if (this.mouseX >= 0 && this.mouseY >= 0) {
        const hdx = this.mouseX - p.x;
        const hdy = this.mouseY - p.y;
        if (hdx * hdx + hdy * hdy <= (dotR + 6) * (dotR + 6)) {
          newHover = { ...pt, screenX: p.x, screenY: p.y };
        }
      }
    });

    this.hoverPoint = newHover;
    this.canvas.style.cursor = this.isDragging ? 'grabbing'
      : (newHover ? 'pointer' : 'grab');
  }

  /** Tooltip when hovering over an IP dot. */
  _drawTooltip(ctx) {
    if (!this.hoverPoint) return;

    const hp = this.hoverPoint;
    const lines = [
      hp.ip,
      hp.country || 'Unknown',
      `${hp.packets} packet${hp.packets !== 1 ? 's' : ''}`,
    ];

    ctx.font = '12px "Segoe UI", system-ui, sans-serif';
    let maxW = 0;
    lines.forEach(l => {
      const w = ctx.measureText(l).width;
      if (w > maxW) maxW = w;
    });

    const pad = 10;
    const lh  = 18;
    const bw  = maxW + pad * 2;
    const bh  = lines.length * lh + pad * 2;

    // Position tooltip to the right of the dot; flip if near edge
    let tx = hp.screenX + hp.radius + 12;
    let ty = hp.screenY - bh / 2;
    if (tx + bw > this.width - 10) tx = hp.screenX - bw - hp.radius - 12;
    if (ty < 10) ty = 10;
    if (ty + bh > this.height - 10) ty = this.height - bh - 10;

    // Tooltip background
    ctx.fillStyle   = 'rgba(10, 16, 30, 0.92)';
    ctx.strokeStyle = 'rgba(0, 200, 255, 0.4)';
    ctx.lineWidth   = 1;
    this._roundRect(ctx, tx, ty, bw, bh, 6);
    ctx.fill();
    ctx.stroke();

    // Text
    ctx.textAlign    = 'left';
    ctx.textBaseline = 'middle';
    lines.forEach((l, i) => {
      if (i === 0) {
        ctx.font = 'bold 12px "Segoe UI", system-ui, sans-serif';
        ctx.fillStyle = '#00f0ff';
      } else {
        ctx.font = '11px "Segoe UI", system-ui, sans-serif';
        ctx.fillStyle = '#c0c8d8';
      }
      ctx.fillText(l, tx + pad, ty + pad + i * lh + lh / 2);
    });
  }

  /** Stats overlay in the top-right corner. */
  _drawStats(ctx, W) {
    const pad = 14;
    const x   = W - pad;

    ctx.textAlign    = 'right';
    ctx.textBaseline = 'top';
    ctx.font = 'bold 11px "Segoe UI", system-ui, sans-serif';

    // Semi-transparent backdrop
    const bw = 140;
    const bh = 58;
    ctx.fillStyle = 'rgba(10, 16, 30, 0.65)';
    this._roundRect(ctx, x - bw, pad - 4, bw + 4, bh, 6);
    ctx.fill();

    ctx.fillStyle = '#00f0ff';
    ctx.fillText(`Public IPs: ${this.stats.publicCount}`, x, pad);
    ctx.fillStyle = '#ff006e';
    ctx.fillText(`Private IPs: ${this.stats.privateCount}`, x, pad + 17);
    ctx.fillStyle = '#b0b8cc';
    ctx.fillText(`Regions: ${this.stats.regionCount}`, x, pad + 34);
  }

  /** Legend in the bottom-left corner. */
  _drawLegend(ctx, H) {
    const pad = 14;
    const x   = pad;
    const y   = H - 60;
    const bw  = 130;
    const bh  = 50;

    ctx.fillStyle = 'rgba(10, 16, 30, 0.65)';
    this._roundRect(ctx, x - 4, y - 4, bw, bh, 6);
    ctx.fill();

    const items = [
      { color: '#00f0ff', label: 'Source' },
      { color: '#ff006e', label: 'Destination' },
    ];

    ctx.textAlign    = 'left';
    ctx.textBaseline = 'middle';
    ctx.font = '11px "Segoe UI", system-ui, sans-serif';

    items.forEach((item, i) => {
      const iy = y + 12 + i * 18;

      // Dot
      ctx.beginPath();
      ctx.arc(x + 8, iy, 4, 0, Math.PI * 2);
      ctx.fillStyle = item.color;
      ctx.fill();

      // Label
      ctx.fillStyle = '#c0c8d8';
      ctx.fillText(item.label, x + 20, iy);
    });
  }

  // ────────────────────────────────────────────────────────────────────────
  //  Utility
  // ────────────────────────────────────────────────────────────────────────

  /** Cross-browser rounded rectangle (uses native roundRect when available). */
  _roundRect(ctx, x, y, w, h, r) {
    if (ctx.roundRect) {
      ctx.beginPath();
      ctx.roundRect(x, y, w, h, r);
    } else {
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
  }
}

// ── Export ──
window.GeoMap = GeoMap;
