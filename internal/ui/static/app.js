// Rakos Offline Graph Explorer — Query-First Layered SVG DAG, Per-Node Dragging & Inspector
(function () {
  "use strict";

  const NODE_WIDTH = 210;
  const NODE_HEIGHT = 64;
  const LAYER_GAP_X = 290;
  const NODE_GAP_Y = 92;

  const state = {
    currentLens: "",
    currentGraph: null,
    selectedNodeId: null,
    posById: new Map(),
    customPositions: new Map(),
    edgesGroupEl: null,
    panX: 60,
    panY: 60,
    scale: 1,
    // Μετακίνηση καμβά (όταν σέρνεις το κενό φόντο)
    isPanningCanvas: false,
    panStartX: 0,
    panStartY: 0,
    // Ανεξάρτητη μετακίνηση μεμονωμένου κόμβου (όταν πιάνεις έναν κόμβο)
    draggingNodeId: null,
    nodeStartMouseX: 0,
    nodeStartMouseY: 0,
    nodeOrigX: 0,
    nodeOrigY: 0,
    nodeDragMoved: false,
    graphBounds: { minX: 0, minY: 0, maxX: 800, maxY: 500 },
  };

  // Στοιχεία DOM
  const topbar = document.getElementById("topbar");
  const landingView = document.getElementById("landingView");
  const workspaceView = document.getElementById("workspaceView");
  const heroSearchInput = document.getElementById("heroSearchInput");
  const heroSearchDropdown = document.getElementById("heroSearchDropdown");
  const topSearchInput = document.getElementById("topSearchInput");
  const topSearchDropdown = document.getElementById("topSearchDropdown");
  const landingMetaText = document.getElementById("landingMetaText");
  const metaTargetBadge = document.getElementById("metaTargetBadge");
  const lensTitle = document.getElementById("lensTitle");
  const lensDesc = document.getElementById("lensDesc");
  const emptyGraphNotice = document.getElementById("emptyGraphNotice");
  const graphSvg = document.getElementById("graphSvg");
  const viewportGroup = document.getElementById("viewportGroup");
  const sidePanel = document.getElementById("sidePanel");
  const inspTypeBadge = document.getElementById("inspTypeBadge");
  const inspLabel = document.getElementById("inspLabel");
  const inspKey = document.getElementById("inspKey");
  const inspQuickActions = document.getElementById("inspQuickActions");
  const inspBody = document.getElementById("inspBody");
  const toastEl = document.getElementById("toast");

  // ============================================================================
  // Διαχείριση Θέματος (System Light / Dark + Χειροκίνητη Εναλλαγή)
  // ============================================================================
  function initTheme() {
    const saved = localStorage.getItem("rakos_theme");
    if (saved === "light" || saved === "dark") {
      document.documentElement.setAttribute("data-theme", saved);
    }
  }

  function toggleTheme() {
    const cur = document.documentElement.getAttribute("data-theme");
    const prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    let next = "dark";
    if (cur === "dark" || (!cur && prefersDark)) {
      next = "light";
    }
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("rakos_theme", next);
    if (state.currentGraph) {
      renderGraph(state.currentGraph, false);
    }
  }

  // ============================================================================
  // Αρχικά Μεταδεδομένα Βάσης
  // ============================================================================
  async function loadMeta() {
    try {
      const res = await fetch("/api/meta");
      const data = await res.json();
      const totalNodes = data.stats ? data.stats.TotalNodes : 0;
      const totalEdges = data.stats ? data.stats.TotalEdges : 0;
      let txt = `${data.db_path} • Κόμβοι: ${totalNodes} • Ακμές: ${totalEdges}`;
      if (data.target_env) {
        txt += ` • Target: ${data.target_env}`;
        metaTargetBadge.textContent = `🎯 ${data.target_env}`;
        metaTargetBadge.classList.remove("hidden");
      }
      landingMetaText.textContent = txt;
    } catch (_) {
      landingMetaText.textContent = "Σύνδεση με τοπική βάση Rakos...";
    }
  }

  // ============================================================================
  // Instant Search / Autocomplete
  // ============================================================================
  function bindSearchBox(inputEl, dropdownEl) {
    let timer = null;
    inputEl.addEventListener("focus", () => triggerSearch(inputEl.value, dropdownEl));
    inputEl.addEventListener("input", () => {
      clearTimeout(timer);
      timer = setTimeout(() => triggerSearch(inputEl.value, dropdownEl), 80);
    });
  }

  async function triggerSearch(q, dropdownEl) {
    try {
      const res = await fetch(`/api/search?q=${encodeURIComponent(q)}`);
      const data = await res.json();
      const items = data.results || [];
      if (items.length === 0) {
        dropdownEl.classList.add("hidden");
        return;
      }
      dropdownEl.innerHTML = "";
      items.forEach((it) => {
        const row = document.createElement("div");
        row.className = "search-item";
        row.innerHTML = `
          <div class="search-item-main">
            <span class="search-item-label">${escapeHTML(it.label)}</span>
            <span class="search-item-sub">${escapeHTML(it.subtitle || "")}</span>
          </div>
          <span class="node-type-pill">${escapeHTML(it.type)}</span>
        `;
        row.addEventListener("click", () => {
          dropdownEl.classList.add("hidden");
          handleSearchResultSelection(it);
        });
        dropdownEl.appendChild(row);
      });
      dropdownEl.classList.remove("hidden");
    } catch (_) {
      dropdownEl.classList.add("hidden");
    }
  }

  function handleSearchResultSelection(item) {
    if (item.type === "IDENTITY" || item.type === "SECRET" || item.type === "CREDENTIAL") {
      loadLens("blast-radius", { id: item.id }, item.id);
    } else if (item.type === "HOST") {
      loadLens("host-focus", { id: item.id }, item.id);
    } else if (item.type === "FINDING") {
      loadLens("attack-path", {}, item.id);
    } else {
      loadLens("topology", {}, item.id);
    }
  }

  document.addEventListener("click", (ev) => {
    if (!ev.target.closest(".hero-search-wrap")) {
      heroSearchDropdown.classList.add("hidden");
    }
    if (!ev.target.closest(".top-search-wrap")) {
      topSearchDropdown.classList.add("hidden");
    }
  });

  // ============================================================================
  // Φόρτωση Όψεων (Lenses)
  // ============================================================================
  async function loadLens(lensName, params = {}, inspectAfterId = null) {
    let url = "/api/graph/topology";
    if (lensName === "blast-radius") {
      url = `/api/graph/blast-radius?id=${encodeURIComponent(params.id || "")}`;
    } else if (lensName === "attack-path") {
      url = `/api/graph/attack-path?target=${encodeURIComponent(params.target || "")}`;
    } else if (lensName === "host-focus") {
      url = `/api/graph/host?id=${encodeURIComponent(params.id || "")}`;
    }

    try {
      const res = await fetch(url);
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || "Σφάλμα φόρτωσης όψης");
        return;
      }

      state.currentLens = data.lens || lensName;
      state.currentGraph = data;
      // Καθαρισμός προηγούμενων χειροκίνητων θέσεων κατά την αλλαγή όψης
      state.customPositions.clear();

      landingView.classList.add("hidden");
      topbar.classList.remove("hidden");
      workspaceView.classList.remove("hidden");

      document.querySelectorAll(".lens-tab").forEach((btn) => {
        btn.classList.toggle("active", btn.dataset.lens === state.currentLens);
      });

      lensTitle.textContent = data.title || "";
      lensDesc.textContent = data.description || "";

      renderGraph(data, true);

      const autoInspect = inspectAfterId || data.focus_node_id;
      if (autoInspect) {
        state.selectedNodeId = autoInspect;
        updateSelectedNodeOutlines();
        openInspector(autoInspect);
      }
    } catch (_) {
      showToast("Αδυναμία επικοινωνίας με τον Rakos server");
    }
  }

  // ============================================================================
  // Ιεραρχικός SVG DAG Renderer + Ανεξάρτητο Per-Node Dragging (60fps)
  // ============================================================================
  function renderGraph(graph, autoFit) {
    viewportGroup.innerHTML = "";
    state.posById.clear();
    const nodes = graph.nodes || [];
    const edges = graph.edges || [];

    if (nodes.length === 0) {
      emptyGraphNotice.classList.remove("hidden");
      return;
    }
    emptyGraphNotice.classList.add("hidden");

    // 1. Ομαδοποίηση κόμβων ανά Layer (0..N) για αρχική αυτόματη στοίχιση
    const layersMap = new Map();
    nodes.forEach((n) => {
      const l = typeof n.layer === "number" ? n.layer : 0;
      if (!layersMap.has(l)) layersMap.set(l, []);
      layersMap.get(l).push(n);
    });

    const sortedLayerKeys = Array.from(layersMap.keys()).sort((a, b) => a - b);
    let maxColHeight = 0;
    sortedLayerKeys.forEach((lk) => {
      const count = layersMap.get(lk).length;
      const h = count * NODE_HEIGHT + Math.max(0, count - 1) * (NODE_GAP_Y - NODE_HEIGHT);
      if (h > maxColHeight) maxColHeight = h;
    });

    sortedLayerKeys.forEach((lk, colIdx) => {
      const colNodes = layersMap.get(lk);
      const colHeight = colNodes.length * NODE_HEIGHT + Math.max(0, colNodes.length - 1) * (NODE_GAP_Y - NODE_HEIGHT);
      const startY = (maxColHeight - colHeight) / 2;
      const defaultX = colIdx * LAYER_GAP_X;

      colNodes.forEach((n, rowIdx) => {
        const defaultY = startY + rowIdx * NODE_GAP_Y;
        const custom = state.customPositions.get(n.id);
        const x = custom ? custom.x : defaultX;
        const y = custom ? custom.y : defaultY;
        state.posById.set(n.id, { x, y, node: n, groupEl: null, rectEl: null });
      });
    });

    recomputeBounds();

    const styles = getComputedStyle(document.documentElement);
    const nodeBg = styles.getPropertyValue("--node-bg").trim() || "#ffffff";
    const nodeStroke = styles.getPropertyValue("--node-stroke").trim() || "#cbd5e1";
    const textMain = styles.getPropertyValue("--text-main").trim() || "#0f172a";
    const textSub = styles.getPropertyValue("--text-subtle").trim() || "#64748b";

    // 2. Ομάδα Ακμών (ξανασχεδιάζεται δυναμικά όταν σέρνεις έναν κόμβο)
    const edgesGroup = createSVG("g");
    state.edgesGroupEl = edgesGroup;
    viewportGroup.appendChild(edgesGroup);
    renderEdgesOnly();

    // 3. Σχεδίαση Κόμβων (Κάθε κόμβος σέρνεται ανεξάρτητα!)
    const nodesGroup = createSVG("g");
    state.posById.forEach((entry) => {
      const { x, y, node } = entry;
      const accent = colorForNode(node);
      const isSelected = state.selectedNodeId === node.id;

      const g = createSVG("g", {
        transform: `translate(${x}, ${y})`,
        style: "cursor: grab;",
      });

      const rect = createSVG("rect", {
        x: 0,
        y: 0,
        width: NODE_WIDTH,
        height: NODE_HEIGHT,
        rx: 10,
        fill: nodeBg,
        stroke: isSelected ? accent : nodeStroke,
        "stroke-width": isSelected ? "2.5" : "1.3",
      });
      g.appendChild(rect);

      entry.groupEl = g;
      entry.rectEl = rect;

      const stripe = createSVG("rect", {
        x: 0,
        y: 8,
        width: 5,
        height: NODE_HEIGHT - 16,
        rx: 2.5,
        fill: accent,
      });
      g.appendChild(stripe);

      const typeTxt = createSVG("text", {
        x: 14,
        y: 19,
        fill: accent,
        "font-size": "9.5",
        "font-weight": "700",
        "letter-spacing": "0.5",
      });
      typeTxt.textContent = node.type;
      g.appendChild(typeTxt);

      if (node.badge) {
        const bText = truncateText(node.badge, 13);
        const bw = bText.length * 6 + 10;
        const bRect = createSVG("rect", {
          x: NODE_WIDTH - bw - 8,
          y: 7,
          width: bw,
          height: 16,
          rx: 4,
          fill: accent,
          opacity: "0.16",
        });
        const bLbl = createSVG("text", {
          x: NODE_WIDTH - bw / 2 - 8,
          y: 18,
          "text-anchor": "middle",
          fill: accent,
          "font-size": "9",
          "font-weight": "700",
        });
        bLbl.textContent = bText;
        g.appendChild(bRect);
        g.appendChild(bLbl);
      }

      const titleTxt = createSVG("text", {
        x: 14,
        y: 38,
        fill: textMain,
        "font-size": "12.5",
        "font-weight": "700",
      });
      titleTxt.textContent = truncateText(node.label, 24);
      g.appendChild(titleTxt);

      if (node.sublabel) {
        const subTxt = createSVG("text", {
          x: 14,
          y: 53,
          fill: textSub,
          "font-size": "10.5",
        });
        subTxt.textContent = truncateText(node.sublabel, 28);
        g.appendChild(subTxt);
      }

      // Έναρξη drag/click πάνω στον κόμβο (ΧΩΡΙΣ appendChild στο mousedown γιατί ακυρώνει το click στον browser!)
      g.addEventListener("mousedown", (ev) => {
        if (ev.button !== 0) return;
        ev.stopPropagation();
        state.draggingNodeId = node.id;
        state.nodeStartMouseX = ev.clientX;
        state.nodeStartMouseY = ev.clientY;
        state.nodeOrigX = entry.x;
        state.nodeOrigY = entry.y;
        state.nodeDragMoved = false;
        g.style.cursor = "grabbing";
      });

      nodesGroup.appendChild(g);
    });
    viewportGroup.appendChild(nodesGroup);

    if (autoFit) {
      fitGraphToViewport();
    } else {
      applyTransform();
    }
  }

  function renderEdgesOnly() {
    if (!state.edgesGroupEl || !state.currentGraph) return;
    state.edgesGroupEl.innerHTML = "";

    const edges = state.currentGraph.edges || [];
    const styles = getComputedStyle(document.documentElement);
    const surfaceBg = styles.getPropertyValue("--bg-surface").trim() || "#ffffff";

    edges.forEach((ed) => {
      const src = state.posById.get(ed.source);
      const dst = state.posById.get(ed.target);
      if (!src || !dst) return;

      // Έξυπνη επιλογή σημείων σύνδεσης ανάλογα με τη σχετική θέση των δύο κόμβων
      const srcCenterX = src.x + NODE_WIDTH / 2;
      const dstCenterX = dst.x + NODE_WIDTH / 2;
      const forward = dstCenterX >= srcCenterX;

      const x1 = forward ? src.x + NODE_WIDTH : src.x;
      const y1 = src.y + NODE_HEIGHT / 2;
      const x2 = forward ? dst.x : dst.x + NODE_WIDTH;
      const y2 = dst.y + NODE_HEIGHT / 2;
      const dx = Math.max(55, Math.abs(x2 - x1) * 0.45);
      const cx1 = forward ? x1 + dx : x1 - dx;
      const cx2 = forward ? x2 - dx : x2 + dx;

      const edgeColor = colorForEdgeKind(ed.kind);
      const markerId = markerForEdgeKind(ed.kind);

      const path = createSVG("path", {
        d: `M ${x1} ${y1} C ${cx1} ${y1}, ${cx2} ${y2}, ${x2} ${y2}`,
        fill: "none",
        stroke: edgeColor,
        "stroke-width": ed.kind === "valid" || ed.kind === "pivot" ? "2.4" : "1.9",
        "marker-end": `url(#${markerId})`,
      });
      if (ed.kind === "untested") {
        path.setAttribute("stroke-dasharray", "6 5");
      }
      state.edgesGroupEl.appendChild(path);

      if (ed.label) {
        const midX = (x1 + x2) / 2;
        const midY = (y1 + y2) / 2 - 6;
        const lblWidth = Math.min(185, Math.max(54, ed.label.length * 6.4 + 14));

        const pill = createSVG("rect", {
          x: midX - lblWidth / 2,
          y: midY - 10,
          width: lblWidth,
          height: 18,
          rx: 5,
          fill: surfaceBg,
          stroke: edgeColor,
          "stroke-width": "1",
          opacity: "0.94",
        });
        const txt = createSVG("text", {
          x: midX,
          y: midY + 3,
          "text-anchor": "middle",
          fill: edgeColor,
          "font-size": "10",
          "font-weight": "600",
          "font-family": "ui-monospace, SFMono-Regular, Consolas, monospace",
        });
        txt.textContent = truncateText(ed.label, 27);
        state.edgesGroupEl.appendChild(pill);
        state.edgesGroupEl.appendChild(txt);
      }
    });
  }

  function updateSelectedNodeOutlines() {
    const styles = getComputedStyle(document.documentElement);
    const nodeStroke = styles.getPropertyValue("--node-stroke").trim() || "#cbd5e1";
    state.posById.forEach((entry) => {
      if (!entry.rectEl) return;
      const isSel = state.selectedNodeId === entry.node.id;
      const accent = colorForNode(entry.node);
      entry.rectEl.setAttribute("stroke", isSel ? accent : nodeStroke);
      entry.rectEl.setAttribute("stroke-width", isSel ? "2.5" : "1.3");
    });
  }

  function recomputeBounds() {
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    state.posById.forEach(({ x, y }) => {
      if (x < minX) minX = x;
      if (y < minY) minY = y;
      if (x + NODE_WIDTH > maxX) maxX = x + NODE_WIDTH;
      if (y + NODE_HEIGHT > maxY) maxY = y + NODE_HEIGHT;
    });
    if (minX === Infinity) {
      state.graphBounds = { minX: 0, minY: 0, maxX: 800, maxY: 500 };
    } else {
      state.graphBounds = { minX, minY, maxX, maxY };
    }
  }

  function colorForEdgeKind(kind) {
    switch (kind) {
      case "valid": return "#10b981";
      case "failed": return "#ef4444";
      case "untested": return "#94a3b8";
      case "pivot": return "#0ea5e9";
      case "attack": return "#f59e0b";
      default: return "#64748b";
    }
  }

  function markerForEdgeKind(kind) {
    switch (kind) {
      case "valid":
      case "failed":
      case "untested":
      case "pivot":
      case "attack":
        return `arrow-${kind}`;
      default:
        return "arrow-normal";
    }
  }

  function colorForNode(n) {
    switch (n.type) {
      case "HOST":
        if (n.badge && n.badge !== "NONE") return "#10b981";
        return "#3b82f6";
      case "SUBNET": return "#0ea5e9";
      case "VHOST": return "#8b5cf6";
      case "IDENTITY": return "#14b8a6";
      case "SECRET":
      case "CREDENTIAL": return "#eab308";
      case "FINDING":
        if (n.severity === "critical" || n.severity === "high") return "#ef4444";
        return "#f59e0b";
      case "GOAL": return "#10b981";
      default: return "#64748b";
    }
  }

  // ============================================================================
  // Μετακίνηση Καμβά (Φόντο) vs Ανεξάρτητη Μετακίνηση Κόμβου + Zoom
  // ============================================================================
  function fitGraphToViewport() {
    recomputeBounds();
    const rect = graphSvg.getBoundingClientRect();
    const w = Math.max(300, rect.width);
    const h = Math.max(250, rect.height);
    const gw = Math.max(100, state.graphBounds.maxX - state.graphBounds.minX);
    const gh = Math.max(100, state.graphBounds.maxY - state.graphBounds.minY);

    const pad = 90;
    const scaleX = (w - pad * 2) / gw;
    const scaleY = (h - pad * 2) / gh;
    state.scale = Math.min(1.25, Math.max(0.35, Math.min(scaleX, scaleY)));

    state.panX = (w - gw * state.scale) / 2 - state.graphBounds.minX * state.scale;
    state.panY = (h - gh * state.scale) / 2 - state.graphBounds.minY * state.scale;
    applyTransform();
  }

  function applyTransform() {
    viewportGroup.setAttribute("transform", `translate(${state.panX}, ${state.panY}) scale(${state.scale})`);
  }

  // Όταν κάνεις mousedown στο ΚΕΝΟ ΦΟΝΤΟ -> Pan ολόκληρου του καμβά
  graphSvg.addEventListener("mousedown", (ev) => {
    if (ev.button !== 0) return;
    state.isPanningCanvas = true;
    state.panStartX = ev.clientX - state.panX;
    state.panStartY = ev.clientY - state.panY;
  });

  window.addEventListener("mousemove", (ev) => {
    // 1. Ανεξάρτητο σύρσιμο μεμονωμένου κόμβου
    if (state.draggingNodeId) {
      const dxScreen = ev.clientX - state.nodeStartMouseX;
      const dyScreen = ev.clientY - state.nodeStartMouseY;
      const entry = state.posById.get(state.draggingNodeId);
      if (!state.nodeDragMoved && Math.hypot(dxScreen, dyScreen) > 5) {
        state.nodeDragMoved = true;
        // Φέρνουμε τον κόμβο μπροστά ΜΟΝΟ εφόσον ξεκίνησε πραγματικό σύρσιμο!
        if (entry && entry.groupEl && entry.groupEl.parentNode) {
          entry.groupEl.parentNode.appendChild(entry.groupEl);
        }
      }
      if (state.nodeDragMoved && entry && entry.groupEl) {
        entry.x = state.nodeOrigX + dxScreen / state.scale;
        entry.y = state.nodeOrigY + dyScreen / state.scale;
        entry.groupEl.setAttribute("transform", `translate(${entry.x}, ${entry.y})`);
        state.customPositions.set(state.draggingNodeId, { x: entry.x, y: entry.y });
        renderEdgesOnly();
      }
      return;
    }

    // 2. Σύρσιμο φόντου καμβά
    if (state.isPanningCanvas) {
      state.panX = ev.clientX - state.panStartX;
      state.panY = ev.clientY - state.panStartY;
      applyTransform();
    }
  });

  window.addEventListener("mouseup", () => {
    if (state.draggingNodeId) {
      const clickedOrDraggedId = state.draggingNodeId;
      const wasDragged = state.nodeDragMoved;
      const entry = state.posById.get(clickedOrDraggedId);
      if (entry && entry.groupEl) {
        entry.groupEl.style.cursor = "grab";
      }
      state.draggingNodeId = null;
      state.nodeDragMoved = false;

      if (wasDragged) {
        recomputeBounds();
      } else {
        // Καθαρό κλικ πάνω στον κόμβο -> άνοιγμα του Side-Panel Inspector!
        state.selectedNodeId = clickedOrDraggedId;
        updateSelectedNodeOutlines();
        openInspector(clickedOrDraggedId);
      }
    }
    state.isPanningCanvas = false;
  });

  graphSvg.addEventListener("wheel", (ev) => {
    ev.preventDefault();
    const factor = ev.deltaY < 0 ? 1.1 : 0.9;
    const nextScale = Math.min(2.4, Math.max(0.25, state.scale * factor));
    const rect = graphSvg.getBoundingClientRect();
    const mx = ev.clientX - rect.left;
    const my = ev.clientY - rect.top;

    state.panX = mx - ((mx - state.panX) / state.scale) * nextScale;
    state.panY = my - ((my - state.panY) / state.scale) * nextScale;
    state.scale = nextScale;
    applyTransform();
  }, { passive: false });

  // ============================================================================
  // Δεξί Side-Panel (Inspector Drawer)
  // ============================================================================
  async function openInspector(nodeId) {
    try {
      const res = await fetch(`/api/node?id=${encodeURIComponent(nodeId)}`);
      if (!res.ok) return;
      const d = await res.json();

      inspTypeBadge.textContent = d.type;
      inspLabel.textContent = d.label;
      inspKey.textContent = d.canonical_key;

      inspQuickActions.innerHTML = "";
      if (d.type === "HOST") {
        addQuickBtn("Host Focus", () => loadLens("host-focus", { id: d.id }, d.id));
        addQuickBtn("Attack Path", () => loadLens("attack-path", { target: d.id }, d.id));
      } else if (d.type === "IDENTITY" || d.type === "SECRET" || d.type === "CREDENTIAL") {
        addQuickBtn("Δες Blast Radius", () => loadLens("blast-radius", { id: d.id }, d.id));
      }

      let html = "";

      const propKeys = Object.keys(d.properties || {});
      if (propKeys.length > 0) {
        html += `<div class="insp-section"><h4>Ιδιότητες Κόμβου</h4><table class="kv-table">`;
        propKeys.forEach((k) => {
          const val = typeof d.properties[k] === "object" ? JSON.stringify(d.properties[k]) : String(d.properties[k]);
          html += `<tr><td>${escapeHTML(k)}</td><td>${escapeHTML(val)}</td></tr>`;
        });
        html += `</table></div>`;
      }

      if (d.services && d.services.length > 0) {
        html += `<div class="insp-section"><h4>Ανοιχτές Πόρτες &amp; Υπηρεσίες (${d.services.length})</h4>`;
        d.services.forEach((s) => {
          const prod = [s.product, s.version].filter(Boolean).join(" ");
          const locBadge = s.exposure === "LOCAL_ONLY" ? `<span class="badge-local">127.0.0.1 LOCAL</span>` : "";
          html += `
            <div class="mini-card">
              <div class="mini-card-head">
                <span>${s.port}/${escapeHTML(s.proto)} (${escapeHTML(s.service || "tcp")})</span>
                ${locBadge}
              </div>
              ${prod ? `<div class="mini-sub">${escapeHTML(prod)}</div>` : ""}
            </div>`;
        });
        html += `</div>`;
      }

      if (d.endpoints && d.endpoints.length > 0) {
        html += `<div class="insp-section"><h4>Endpoints &amp; Shares (${d.endpoints.length})</h4>`;
        d.endpoints.forEach((ep) => {
          const right = ep.permissions ? ep.permissions : (ep.status_code ? `HTTP ${ep.status_code}` : "");
          html += `
            <div class="mini-card">
              <div class="mini-card-head">
                <span>${escapeHTML(truncateText(ep.label, 34))}</span>
                <span>${escapeHTML(right)}</span>
              </div>
            </div>`;
        });
        html += `</div>`;
      }

      if (d.findings && d.findings.length > 0) {
        html += `<div class="insp-section"><h4>Συσχετισμένα Ευρήματα (${d.findings.length})</h4>`;
        d.findings.forEach((f) => {
          html += `
            <div class="mini-card">
              <div class="mini-card-head">
                <span>[${escapeHTML(f.Severity.toUpperCase())}] ${escapeHTML(f.Title)}</span>
              </div>
              <div class="mini-sub">${escapeHTML(f.Category)} • ${escapeHTML(f.Status)} • ${escapeHTML(f.FindingID)}</div>
            </div>`;
        });
        html += `</div>`;
      }

      if (d.artifacts && d.artifacts.length > 0) {
        html += `<div class="insp-section"><h4>Artifacts &amp; Loot (${d.artifacts.length})</h4>`;
        d.artifacts.forEach((a) => {
          html += `
            <div class="mini-card">
              <div class="mini-card-head"><span>${escapeHTML(a.label)}</span></div>
              <div class="mini-sub">SHA-256: ${escapeHTML((a.sha256 || "").slice(0, 20))}...</div>
            </div>`;
        });
        html += `</div>`;
      }

      if (d.relations && d.relations.length > 0) {
        html += `<div class="insp-section"><h4>Συνδέσεις Γραφήματος (${d.relations.length})</h4>`;
        d.relations.forEach((r) => {
          html += `
            <div class="mini-card">
              <div class="mini-card-head">
                <span>${escapeHTML(r.direction)} ${escapeHTML(r.relation)}</span>
                <span>${escapeHTML(r.peer_type)}</span>
              </div>
              <div class="mini-sub">${escapeHTML(r.peer_label)} (${escapeHTML(r.status)})</div>
            </div>`;
        });
        html += `</div>`;
      }

      if (d.evidence && d.evidence.length > 0) {
        html += `<div class="insp-section"><h4>Πειστήρια (Evidence Trail)</h4>`;
        d.evidence.forEach((ev) => {
          html += `
            <div class="mini-card">
              <div class="mini-card-head">
                <span>${escapeHTML(ev.source_tool)}</span>
                <span>${escapeHTML(ev.id)}</span>
              </div>
              <div class="mini-sub">${escapeHTML(ev.raw_file_path || ev.notes || "-")}</div>
              ${ev.sha256_hash ? `<div class="mini-sub">sha256: ${escapeHTML(ev.sha256_hash.slice(0, 24))}…</div>` : ""}
            </div>`;
        });
        html += `</div>`;
      }

      inspBody.innerHTML = html;
      sidePanel.classList.remove("hidden");
    } catch (_) {}
  }

  function addQuickBtn(label, onClick) {
    const b = document.createElement("button");
    b.className = "icon-btn";
    b.textContent = label;
    b.addEventListener("click", onClick);
    inspQuickActions.appendChild(b);
  }

  // ============================================================================
  // Εξαγωγή 2x HiDPI PNG απευθείας στον φάκελο evidence/ (κρατάει τις θέσεις σου!)
  // ============================================================================
  async function saveGraphToEvidencePNG() {
    if (!state.currentGraph || !state.currentGraph.nodes || state.currentGraph.nodes.length === 0) {
      showToast("Δεν υπάρχει ενεργό γράφημα για εξαγωγή");
      return;
    }

    recomputeBounds();
    const pad = 50;
    const minX = state.graphBounds.minX - pad;
    const minY = state.graphBounds.minY - pad;
    const width = Math.max(400, state.graphBounds.maxX - state.graphBounds.minX + pad * 2);
    const height = Math.max(260, state.graphBounds.maxY - state.graphBounds.minY + pad * 2);

    const clonedSvg = graphSvg.cloneNode(true);
    clonedSvg.setAttribute("width", width);
    clonedSvg.setAttribute("height", height);
    clonedSvg.setAttribute("viewBox", `${minX} ${minY} ${width} ${height}`);
    const clonedVp = clonedSvg.querySelector("#viewportGroup");
    if (clonedVp) {
      clonedVp.setAttribute("transform", "translate(0,0) scale(1)");
    }

    const styles = getComputedStyle(document.documentElement);
    const bgCanvas = styles.getPropertyValue("--bg-canvas").trim() || "#f8fafc";

    const serializer = new XMLSerializer();
    const svgString = serializer.serializeToString(clonedSvg);
    const svgBlob = new Blob([svgString], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(svgBlob);

    const img = new Image();
    img.onload = async () => {
      const scaleFactor = 2;
      const canvas = document.createElement("canvas");
      canvas.width = width * scaleFactor;
      canvas.height = height * scaleFactor;
      const ctx = canvas.getContext("2d");
      ctx.scale(scaleFactor, scaleFactor);
      ctx.fillStyle = bgCanvas;
      ctx.fillRect(0, 0, width, height);
      ctx.drawImage(img, 0, 0, width, height);
      URL.revokeObjectURL(url);

      const dataURL = canvas.toDataURL("image/png");
      const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
      const fname = `rakos_${state.currentLens || "graph"}_${stamp}.png`;

      try {
        const resp = await fetch("/api/save-evidence", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ filename: fname, data_url: dataURL }),
        });
        const out = await resp.json();
        if (resp.ok) {
          showToast(`Αποθηκεύτηκε στο: ${out.saved_path}`);
        } else {
          showToast(out.error || "Αποτυχία αποθήκευσης PNG");
        }
      } catch (_) {
        showToast("Σφάλμα αποθήκευσης PNG");
      }
    };
    img.src = url;
  }

  // ============================================================================
  // Βοηθητικές Συναρτήσεις & Event Listeners
  // ============================================================================
  function createSVG(tag, attrs = {}) {
    const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
    Object.keys(attrs).forEach((k) => el.setAttribute(k, attrs[k]));
    return el;
  }

  function truncateText(s, max) {
    if (!s) return "";
    return s.length > max ? s.slice(0, max - 1) + "…" : s;
  }

  function escapeHTML(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  let toastTimer = null;
  function showToast(msg) {
    toastEl.textContent = msg;
    toastEl.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.add("hidden"), 3800);
  }

  document.querySelectorAll(".lens-card, .lens-tab").forEach((btn) => {
    btn.addEventListener("click", () => loadLens(btn.dataset.lens));
  });

  document.getElementById("btnHome").addEventListener("click", () => {
    workspaceView.classList.add("hidden");
    topbar.classList.add("hidden");
    landingView.classList.remove("hidden");
    loadMeta();
  });

  document.getElementById("btnAutoLayout").addEventListener("click", () => {
    state.customPositions.clear();
    if (state.currentGraph) {
      renderGraph(state.currentGraph, true);
    }
  });

  document.getElementById("btnFit").addEventListener("click", fitGraphToViewport);
  document.getElementById("btnSaveEvidence").addEventListener("click", saveGraphToEvidencePNG);
  document.getElementById("btnThemeToggle").addEventListener("click", toggleTheme);
  document.getElementById("btnThemeLanding").addEventListener("click", toggleTheme);
  document.getElementById("btnClosePanel").addEventListener("click", () => {
    sidePanel.classList.add("hidden");
    state.selectedNodeId = null;
    updateSelectedNodeOutlines();
  });

  initTheme();
  bindSearchBox(heroSearchInput, heroSearchDropdown);
  bindSearchBox(topSearchInput, topSearchDropdown);
  loadMeta();
})();
