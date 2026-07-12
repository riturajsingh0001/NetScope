'use strict';

class NetworkGraph {
  constructor(canvasId) {
    this.canvasId = canvasId;
    this.canvas = document.getElementById(canvasId);
    if (!this.canvas) return;
    this.ctx = this.canvas.getContext('2d');
    
    this.nodes = [];
    this.edges = [];
    this.animFrame = null;
    this.isDragging = false;
    this.dragNode = null;
    this.hoverNode = null;
    this.transform = { x: 0, y: 0, scale: 1 };
    
    this.iterations = 0;
    this.maxIterations = 300;
    
    this.width = this.canvas.parentElement.clientWidth;
    this.height = this.canvas.parentElement.clientHeight || 400;
    
    this.resize = this.resize.bind(this);
    window.addEventListener('resize', this.resize);
    this.setupInteractions();
  }

  resize() {
    if (!this.canvas || !this.canvas.parentElement) return;
    const rect = this.canvas.parentElement.getBoundingClientRect();
    this.width = rect.width;
    this.height = rect.height || 400;
    
    const dpr = window.devicePixelRatio || 1;
    this.canvas.width = this.width * dpr;
    this.canvas.height = this.height * dpr;
    this.canvas.style.width = `${this.width}px`;
    this.canvas.style.height = `${this.height}px`;
    this.ctx.scale(dpr, dpr);
    
    if (this.nodes.length > 0) this.draw();
  }

  render(packets) {
    if (!this.canvas) return;
    this.resize();
    this.prepareData(packets);
    this.iterations = 0;
    this.animate();
  }

  prepareData(packets) {
    const nodeMap = new Map();
    const edgeMap = new Map();

    (packets || []).forEach(p => {
      if (!p.srcIP || !p.dstIP) return;
      
      // Nodes
      if (!nodeMap.has(p.srcIP)) nodeMap.set(p.srcIP, { ip: p.srcIP, sent: 0, received: 0, packets: 0 });
      if (!nodeMap.has(p.dstIP)) nodeMap.set(p.dstIP, { ip: p.dstIP, sent: 0, received: 0, packets: 0 });
      
      nodeMap.get(p.srcIP).sent++;
      nodeMap.get(p.srcIP).packets++;
      nodeMap.get(p.dstIP).received++;
      nodeMap.get(p.dstIP).packets++;

      // Edges (undirected for graph structure)
      const ips = [p.srcIP, p.dstIP].sort();
      const edgeKey = `${ips[0]}-${ips[1]}`;
      if (!edgeMap.has(edgeKey)) {
        edgeMap.set(edgeKey, { sourceId: ips[0], targetId: ips[1], packets: 0, bytes: 0, proto: p.protocol });
      }
      const edge = edgeMap.get(edgeKey);
      edge.packets++;
      edge.bytes += (p.rawLength || p.length || 0);
    });

    // Determine min/max for scaling
    let maxPackets = 0;
    nodeMap.forEach(n => { if (n.packets > maxPackets) maxPackets = n.packets; });
    
    let maxEdgePackets = 0;
    edgeMap.forEach(e => { if (e.packets > maxEdgePackets) maxEdgePackets = e.packets; });

    // Initialize nodes
    this.nodes = Array.from(nodeMap.values()).map(n => {
      // Color logic based on role
      let color = '#60a5fa'; // balanced (blue)
      if (n.sent > n.received * 2) color = '#f87171'; // source heavy (red)
      else if (n.received > n.sent * 2) color = '#34d399'; // dest heavy (green)
      else color = '#a78bfa'; // violet (default/mixed)

      return {
        id: n.ip,
        ip: n.ip,
        packets: n.packets,
        radius: Math.max(6, Math.min(30, (n.packets / Math.max(1, maxPackets)) * 25 + 5)),
        color: color,
        x: this.width/2 + (Math.random() - 0.5) * 100,
        y: this.height/2 + (Math.random() - 0.5) * 100,
        vx: 0, vy: 0,
        fixed: false,
        edges: []
      };
    });

    const nodeIndex = new Map(this.nodes.map(n => [n.id, n]));

    this.edges = Array.from(edgeMap.values()).map(e => {
      const source = nodeIndex.get(e.sourceId);
      const target = nodeIndex.get(e.targetId);
      const edgeObj = {
        source, target,
        packets: e.packets,
        bytes: e.bytes,
        proto: e.proto,
        thickness: Math.max(1, Math.min(6, (e.packets / Math.max(1, maxEdgePackets)) * 5 + 1))
      };
      source.edges.push(edgeObj);
      target.edges.push(edgeObj);
      return edgeObj;
    });
  }

  animate() {
    if (this.iterations < this.maxIterations) {
      this.simulate();
      this.iterations++;
      this.draw();
      this.animFrame = requestAnimationFrame(() => this.animate());
    } else {
      this.draw();
    }
  }

  simulate() {
    const k = Math.sqrt((this.width * this.height) / (this.nodes.length + 1));
    const repulsion = k * k;
    const attraction = 0.01;
    const damping = 0.85;

    // Repulsion
    for (let i = 0; i < this.nodes.length; i++) {
      for (let j = i + 1; j < this.nodes.length; j++) {
        const n1 = this.nodes[i];
        const n2 = this.nodes[j];
        const dx = n1.x - n2.x;
        const dy = n1.y - n2.y;
        const distSq = dx*dx + dy*dy;
        
        if (distSq > 0 && distSq < repulsion * 4) {
          const dist = Math.sqrt(distSq);
          const force = repulsion / distSq;
          const fx = (dx / dist) * force;
          const fy = (dy / dist) * force;
          
          if (!n1.fixed) { n1.vx += fx; n1.vy += fy; }
          if (!n2.fixed) { n2.vx -= fx; n2.vy -= fy; }
        }
      }
    }

    // Attraction
    this.edges.forEach(e => {
      const dx = e.target.x - e.source.x;
      const dy = e.target.y - e.source.y;
      const dist = Math.sqrt(dx*dx + dy*dy);
      
      if (dist > 0) {
        const force = (dist * dist) / k * attraction;
        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;
        
        if (!e.source.fixed) { e.source.vx += fx; e.source.vy += fy; }
        if (!e.target.fixed) { e.target.vx -= fx; e.target.vy -= fy; }
      }
    });

    // Gravity (pull to center)
    const cx = this.width / 2;
    const cy = this.height / 2;
    const gravity = 0.05;

    this.nodes.forEach(n => {
      if (!n.fixed) {
        n.vx += (cx - n.x) * gravity;
        n.vy += (cy - n.y) * gravity;
        
        n.x += n.vx;
        n.y += n.vy;
        
        n.vx *= damping;
        n.vy *= damping;
      }
    });
  }

  draw() {
    if (!this.ctx) return;
    this.ctx.clearRect(0, 0, this.width, this.height);
    
    this.ctx.save();
    this.ctx.translate(this.transform.x, this.transform.y);
    this.ctx.scale(this.transform.scale, this.transform.scale);

    // Draw Edges
    this.edges.forEach(e => {
      const isHighlighted = this.hoverNode && (e.source === this.hoverNode || e.target === this.hoverNode);
      const isFaded = this.hoverNode && !isHighlighted;
      
      this.ctx.beginPath();
      this.ctx.moveTo(e.source.x, e.source.y);
      this.ctx.lineTo(e.target.x, e.target.y);
      this.ctx.lineWidth = e.thickness;
      
      if (isHighlighted) {
        // Color by protocol
        const colors = { TCP: '#34d399', UDP: '#60a5fa', DNS: '#fbbf24', HTTP: '#a78bfa' };
        this.ctx.strokeStyle = colors[e.proto] || '#f87171';
      } else if (isFaded) {
        this.ctx.strokeStyle = 'rgba(255,255,255,0.02)';
      } else {
        this.ctx.strokeStyle = 'rgba(255,255,255,0.08)';
      }
      this.ctx.stroke();
    });

    // Draw Nodes
    this.nodes.forEach(n => {
      const isHovered = this.hoverNode === n;
      const isConnected = this.hoverNode && n.edges.some(e => e.source === this.hoverNode || e.target === this.hoverNode);
      const isFaded = this.hoverNode && !isHovered && !isConnected;

      this.ctx.beginPath();
      this.ctx.arc(n.x, n.y, n.radius, 0, Math.PI * 2);
      
      if (isFaded) {
        this.ctx.fillStyle = 'rgba(100,100,100,0.2)';
        this.ctx.strokeStyle = 'transparent';
      } else {
        const grad = this.ctx.createRadialGradient(n.x - n.radius/3, n.y - n.radius/3, 0, n.x, n.y, n.radius);
        grad.addColorStop(0, '#ffffff');
        grad.addColorStop(0.2, n.color);
        grad.addColorStop(1, '#111113');
        this.ctx.fillStyle = grad;
        this.ctx.strokeStyle = n.color;
        this.ctx.lineWidth = isHovered ? 3 : 1;
      }
      
      this.ctx.fill();
      if (!isFaded) this.ctx.stroke();

      // Label
      if (!isFaded && (n.radius > 10 || isHovered || isConnected)) {
        this.ctx.fillStyle = isHovered ? '#ffffff' : '#a1a1aa';
        this.ctx.font = isHovered ? '600 11px sans-serif' : '10px sans-serif';
        this.ctx.textAlign = 'center';
        this.ctx.textBaseline = 'top';
        this.ctx.fillText(n.ip, n.x, n.y + n.radius + 4);
      }
    });

    this.ctx.restore();

    // Draw tooltip
    if (this.hoverNode) {
      this.drawTooltip(this.hoverNode);
    }
  }

  drawTooltip(n) {
    const padding = 8;
    const lineHeights = 16;
    const lines = [
      n.ip,
      `${n.packets} packets`,
      `${n.edges.length} connections`
    ];
    
    this.ctx.font = '12px sans-serif';
    let maxW = 0;
    lines.forEach(l => {
      const w = this.ctx.measureText(l).width;
      if (w > maxW) maxW = w;
    });
    
    const w = maxW + padding * 2;
    const h = lines.length * lineHeights + padding * 2;
    
    let x = (n.x * this.transform.scale) + this.transform.x + n.radius + 10;
    let y = (n.y * this.transform.scale) + this.transform.y - h/2;
    
    if (x + w > this.width) x -= (w + n.radius * 2 + 20);
    if (y < 0) y = 10;
    if (y + h > this.height) y = this.height - h - 10;

    this.ctx.fillStyle = 'rgba(35, 35, 41, 0.9)';
    this.ctx.strokeStyle = '#3f3f46';
    this.ctx.lineWidth = 1;
    this.ctx.beginPath();
    this.ctx.roundRect(x, y, w, h, 6);
    this.ctx.fill();
    this.ctx.stroke();

    this.ctx.fillStyle = '#fafafa';
    this.ctx.textAlign = 'left';
    this.ctx.textBaseline = 'middle';
    
    lines.forEach((l, i) => {
      if (i === 0) this.ctx.font = '600 12px sans-serif';
      else {
        this.ctx.font = '11px sans-serif';
        this.ctx.fillStyle = '#a1a1aa';
      }
      this.ctx.fillText(l, x + padding, y + padding + i * lineHeights + lineHeights/2);
    });
  }

  setupInteractions() {
    let lastX = 0, lastY = 0;
    let isPanning = false;

    const getMousePos = (e) => {
      const rect = this.canvas.getBoundingClientRect();
      return {
        x: (e.clientX - rect.left),
        y: (e.clientY - rect.top)
      };
    };

    const getGraphPos = (mx, my) => {
      return {
        x: (mx - this.transform.x) / this.transform.scale,
        y: (my - this.transform.y) / this.transform.scale
      };
    };

    this.canvas.addEventListener('mousedown', (e) => {
      const pos = getMousePos(e);
      lastX = pos.x; lastY = pos.y;
      
      const gPos = getGraphPos(pos.x, pos.y);
      let clickedNode = null;
      
      // Find clicked node (reverse order for top-most)
      for (let i = this.nodes.length - 1; i >= 0; i--) {
        const n = this.nodes[i];
        const dx = gPos.x - n.x;
        const dy = gPos.y - n.y;
        if (dx*dx + dy*dy <= n.radius*n.radius + 20) { // slight padding for easier click
          clickedNode = n;
          break;
        }
      }

      if (clickedNode) {
        this.isDragging = true;
        this.dragNode = clickedNode;
        this.dragNode.fixed = true;
      } else {
        isPanning = true;
      }
    });

    this.canvas.addEventListener('mousemove', (e) => {
      const pos = getMousePos(e);
      const dx = pos.x - lastX;
      const dy = pos.y - lastY;
      
      if (this.isDragging && this.dragNode) {
        this.dragNode.x += dx / this.transform.scale;
        this.dragNode.y += dy / this.transform.scale;
        // Wake up simulation
        this.iterations = Math.min(this.iterations, this.maxIterations - 50);
        if (this.iterations >= this.maxIterations - 1) this.animate();
        this.draw();
      } else if (isPanning) {
        this.transform.x += dx;
        this.transform.y += dy;
        this.draw();
      } else {
        // Hover detection
        const gPos = getGraphPos(pos.x, pos.y);
        let foundHover = null;
        for (let i = this.nodes.length - 1; i >= 0; i--) {
          const n = this.nodes[i];
          const ndx = gPos.x - n.x;
          const ndy = gPos.y - n.y;
          if (ndx*ndx + ndy*ndy <= n.radius*n.radius + 10) {
            foundHover = n;
            break;
          }
        }
        
        if (this.hoverNode !== foundHover) {
          this.hoverNode = foundHover;
          this.canvas.style.cursor = foundHover ? 'pointer' : 'default';
          this.draw();
        }
      }
      
      lastX = pos.x; lastY = pos.y;
    });

    this.canvas.addEventListener('mouseup', () => {
      if (this.isDragging && this.dragNode) {
        // Uncomment to unfix on release, but often nice to leave them fixed
        // this.dragNode.fixed = false;
      }
      this.isDragging = false;
      this.dragNode = null;
      isPanning = false;
    });

    this.canvas.addEventListener('mouseleave', () => {
      this.isDragging = false;
      this.dragNode = null;
      isPanning = false;
      this.hoverNode = null;
      this.draw();
    });

    this.canvas.addEventListener('wheel', (e) => {
      e.preventDefault();
      const pos = getMousePos(e);
      const zoomSensitivity = 0.001;
      const delta = -e.deltaY * zoomSensitivity;
      const zoomScale = Math.exp(delta);
      
      const newScale = Math.max(0.1, Math.min(5, this.transform.scale * zoomScale));
      const actualZoomScale = newScale / this.transform.scale;
      
      // Zoom toward cursor
      this.transform.x = pos.x - (pos.x - this.transform.x) * actualZoomScale;
      this.transform.y = pos.y - (pos.y - this.transform.y) * actualZoomScale;
      this.transform.scale = newScale;
      
      this.draw();
    }, { passive: false });
  }

  destroy() {
    if (this.animFrame) cancelAnimationFrame(this.animFrame);
    window.removeEventListener('resize', this.resize);
  }
}

window.NetworkGraph = NetworkGraph;
