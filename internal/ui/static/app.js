// Rakos Offline Graph Explorer — Smooth 60fps SVG DAG, Fluid Camera, Edge Flow & Slide-In Inspector
(function () {
  "use strict";

  const NODE_WIDTH = 210;
  const NODE_HEIGHT = 64;
  const LAYER_GAP_X = 290;
  const NODE_GAP_Y = 92;

  const state = {
    currentLens: "",
    currentParams: {},
    currentGraph: null,
    lastRevision: "",
    liveSyncEnabled: true,
    selectedNodeId: null,
    hoveredNodeId: null,
    posById: new Map(),
    customPositions: new Map(),
    edgeRefs: [],
    edgesGroupEl: null,
    panX: 60,
    panY: 60,
    scale: 1,
    // Ομαλή κίνηση κάμερας (tween & wheel zoom damping)
    camAnimFrame: null,
    wheelAnimFrame: null,
    wheelTargetPanX: 60,
    wheelTargetPanY: 60,
    wheelTargetScale: 1,
    layoutAnimFrame: null,
    // Μετακίνηση καμβά (όταν σέρνουμε κενό φόντο)
    isPanningCanvas: false,
    panStartX: 0,
    panStartY: 0,
    // Ανεξάρτητο dragging μεμονωμένου κόμβου
    draggingNodeId: null,
    nodeStartMouseX: 0,
    nodeStartMouseY: 0,
    nodeOrigX: 0,
    nodeOrigY: 0,
    nodeDragMoved: false,
    graphBounds: { minX: 0, minY: 0, maxX: 800, maxY: 500 },
  };

  // DOM Elements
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
  const blastPrincipalWrap = document.getElementById("blastPrincipalWrap");
  const blastPrincipalSelect = document.getElementById("blastPrincipalSelect");
  const btnLiveSync = document.getElementById("btnLiveSync");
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
  const sugCountBadge = document.getElementById("sugCountBadge");
  const sugCountLanding = document.getElementById("sugCountLanding");
  const suggestionsModal = document.getElementById("suggestionsModal");
  const sugTargetInput = document.getElementById("sugTargetInput");
  const sugListBody = document.getElementById("sugListBody");
  const csrfMetaEl = document.querySelector('meta[name="rakos-csrf-token"]');
  const sessionToken = csrfMetaEl ? csrfMetaEl.getAttribute("content") || "" : "";

  // Ασφαλές wrapper για όλα τα /api/* αιτήματα με αυτόματη αποστολή του per-session X-Rakos-Token
  function apiFetch(url, opts = {}) {
    const headers = Object.assign({}, opts.headers || {}, {
      "X-Rakos-Token": sessionToken,
    });
    return fetch(url, Object.assign({}, opts, { headers }));
  }

  function prefersReducedMotion() {
    return window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  }

  function easeOutCubic(t) {
    return 1 - Math.pow(1 - t, 3);
  }

  function cancelCameraAnimations() {
    if (state.camAnimFrame) {
      cancelAnimationFrame(state.camAnimFrame);
      state.camAnimFrame = null;
    }
    if (state.wheelAnimFrame) {
      cancelAnimationFrame(state.wheelAnimFrame);
      state.wheelAnimFrame = null;
    }
  }

  // Ομαλή μετάβαση κάμερας (pan + scale) στα 60fps
  function animateViewportTo(targetPanX, targetPanY, targetScale, durationMs = 360) {
    cancelCameraAnimations();
    if (prefersReducedMotion() || durationMs <= 0) {
      state.panX = targetPanX;
      state.panY = targetPanY;
      state.scale = targetScale;
      applyTransform();
      return;
    }

    const startPanX = state.panX;
    const startPanY = state.panY;
    const startScale = state.scale;
    const startTime = performance.now();

    function step(now) {
      const elapsed = now - startTime;
      const t = Math.min(1, elapsed / durationMs);
      const eased = easeOutCubic(t);

      state.panX = startPanX + (targetPanX - startPanX) * eased;
      state.panY = startPanY + (targetPanY - startPanY) * eased;
      state.scale = startScale + (targetScale - startScale) * eased;
      applyTransform();

      if (t < 1) {
        state.camAnimFrame = requestAnimationFrame(step);
      } else {
        state.camAnimFrame = null;
      }
    }

    state.camAnimFrame = requestAnimationFrame(step);
  }

  // Εστίαση κάμερας σε συγκεκριμένο κόμβο όταν επιλέγεται από αναζήτηση
  function centerCameraOnNode(nodeId) {
    const entry = state.posById.get(nodeId);
    if (!entry) return;
    const rect = graphSvg.getBoundingClientRect();
    const w = Math.max(300, rect.width);
    const h = Math.max(250, rect.height);
    const targetScale = Math.max(state.scale, 0.95);
    const cx = entry.x + NODE_WIDTH / 2;
    const cy = entry.y + NODE_HEIGHT / 2;
    const targetPanX = w / 2 - cx * targetScale;
    const targetPanY = h / 2 - cy * targetScale;
    animateViewportTo(targetPanX, targetPanY, targetScale, 360);
  }

  // ============================================================================
  // Theme Management (System Light / Dark + Manual Override)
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
      renderGraph(state.currentGraph, false, false);
    }
  }

  // ============================================================================
  // Initial Database Metadata
  // ============================================================================
  async function loadMeta() {
    try {
      const res = await apiFetch("/api/meta");
      const data = await res.json();
      const totalNodes = data.stats ? data.stats.TotalNodes : 0;
      const totalEdges = data.stats ? data.stats.TotalEdges : 0;
      let txt = `${data.db_path} • Nodes: ${totalNodes} • Edges: ${totalEdges}`;
      if (data.target_env) {
        txt += ` • Target: ${data.target_env}`;
        metaTargetBadge.textContent = `🎯 ${data.target_env}`;
        metaTargetBadge.classList.remove("hidden");
        if (sugTargetInput && !sugTargetInput.value) {
          sugTargetInput.value = data.target_env;
        }
      }
      updateSuggestionsBadges(typeof data.pending_suggestions === "number" ? data.pending_suggestions : 0);
      if (data.graph_revision) {
        state.lastRevision = data.graph_revision;
      }
      landingMetaText.textContent = txt;
    } catch (_) {
      landingMetaText.textContent = "Connecting to local Rakos database...";
    }
  }

  // Ελαφρύ Live Sync (κάθε 2.5s): ανιχνεύει αλλαγές στη SQLite από το terminal χωρίς να χαλάει pan/zoom/custom positions
  async function pollLiveChanges() {
    if (!state.liveSyncEnabled || !state.currentLens || workspaceView.classList.contains("hidden")) {
      return;
    }
    if (state.draggingNodeId || state.isPanningCanvas) {
      return;
    }
    try {
      const res = await apiFetch("/api/meta");
      if (!res.ok) return;
      const meta = await res.json();
      if (meta.graph_revision && state.lastRevision && meta.graph_revision !== state.lastRevision) {
        state.lastRevision = meta.graph_revision;
        updateSuggestionsBadges(typeof meta.pending_suggestions === "number" ? meta.pending_suggestions : 0);
        await refreshCurrentLensInPlace(true);
      } else if (meta.graph_revision && !state.lastRevision) {
        state.lastRevision = meta.graph_revision;
      }
    } catch (_) {}
  }

  function buildLensURL(lensName, params = {}) {
    if (lensName === "blast-radius") {
      return `/api/graph/blast-radius?id=${encodeURIComponent(params.id || "")}`;
    }
    if (lensName === "attack-path") {
      return `/api/graph/attack-path?target=${encodeURIComponent(params.target || "")}`;
    }
    if (lensName === "host-focus") {
      return `/api/graph/host?id=${encodeURIComponent(params.id || "")}`;
    }
    return "/api/graph/topology";
  }

  async function refreshCurrentLensInPlace(notifyToast = false) {
    if (!state.currentLens) return;
    const prevNodeIds = new Set(Array.from(state.posById.keys()));
    try {
      const res = await apiFetch(buildLensURL(state.currentLens, state.currentParams));
      if (!res.ok) return;
      const data = await res.json();
      state.currentGraph = data;
      lensTitle.textContent = data.title || "";
      lensDesc.textContent = data.description || "";
      renderGraph(data, false, true, false, prevNodeIds);
      if (state.currentLens === "blast-radius") {
        populateBlastPrincipals(data.focus_node_id);
      }
      if (state.selectedNodeId) {
        openInspector(state.selectedNodeId);
      }
      if (notifyToast) {
        showToast("Live sync: graph updated");
      }
    } catch (_) {}
  }

  async function populateBlastPrincipals(activeId) {
    if (!blastPrincipalSelect) return;
    try {
      const res = await apiFetch("/api/principals");
      if (!res.ok) return;
      const data = await res.json();
      const list = data.principals || [];
      if (list.length === 0) {
        blastPrincipalWrap.classList.add("hidden");
        return;
      }
      blastPrincipalSelect.innerHTML = "";
      list.forEach((p) => {
        const opt = document.createElement("option");
        opt.value = p.id;
        opt.textContent = `[${p.type}] ${p.label}` + (p.subtitle ? ` — ${p.subtitle}` : "");
        if (p.id === activeId) opt.selected = true;
        blastPrincipalSelect.appendChild(opt);
      });
      blastPrincipalWrap.classList.remove("hidden");
    } catch (_) {}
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
      const res = await apiFetch(`/api/search?q=${encodeURIComponent(q)}`);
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
  // Lens Loading
  // ============================================================================
  async function loadLens(lensName, params = {}, inspectAfterId = null) {
    const url = buildLensURL(lensName, params);

    try {
      const res = await apiFetch(url);
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || "Failed to load lens");
        return;
      }

      const wasLanding = !landingView.classList.contains("hidden");
      state.currentLens = data.lens || lensName;
      state.currentParams = Object.assign({}, params);
      if (state.currentLens === "blast-radius" && data.focus_node_id && !state.currentParams.id) {
        state.currentParams.id = data.focus_node_id;
      }
      state.currentGraph = data;
      state.customPositions.clear();
      state.hoveredNodeId = null;

      landingView.classList.add("hidden");
      topbar.classList.remove("hidden");
      workspaceView.classList.remove("hidden");

      document.querySelectorAll(".lens-tab").forEach((btn) => {
        btn.classList.toggle("active", btn.dataset.lens === state.currentLens);
      });

      lensTitle.textContent = data.title || "";
      lensDesc.textContent = data.description || "";

      if (state.currentLens === "blast-radius") {
        populateBlastPrincipals(data.focus_node_id);
      } else if (blastPrincipalWrap) {
        blastPrincipalWrap.classList.add("hidden");
      }

      loadMeta();

      const autoInspect = inspectAfterId || data.focus_node_id;
      if (autoInspect) {
        state.selectedNodeId = autoInspect;
        openInspector(autoInspect);
      }

      // Χρήση requestAnimationFrame ώστε αν μόλις ανοίξαμε το workspaceView να έχει έγκυρες διαστάσεις
      requestAnimationFrame(() => {
        renderGraph(data, true, true, !wasLanding);
        if (inspectAfterId && state.posById.has(inspectAfterId)) {
          centerCameraOnNode(inspectAfterId);
        }
      });
    } catch (_) {
      showToast("Unable to reach Rakos server");
    }
  }

  // ============================================================================
  // Hierarchical SVG DAG Renderer + Smooth 60fps Node/Edge Engine
  // ============================================================================
  function computeDefaultLayoutMap(nodes) {
    const defaults = new Map();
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
        defaults.set(n.id, { x: defaultX, y: defaultY, colIdx, rowIdx });
      });
    });

    return defaults;
  }

  function renderGraph(graph, autoFit, animateEntrance = true, animateCamera = true, existingNodeIds = null) {
    if (state.layoutAnimFrame) {
      cancelAnimationFrame(state.layoutAnimFrame);
      state.layoutAnimFrame = null;
    }
    viewportGroup.innerHTML = "";
    state.posById.clear();
    state.edgeRefs = [];

    const nodes = graph.nodes || [];
    if (nodes.length === 0) {
      emptyGraphNotice.classList.remove("hidden");
      return;
    }
    emptyGraphNotice.classList.add("hidden");

    const defaultCoords = computeDefaultLayoutMap(nodes);
    nodes.forEach((n) => {
      const def = defaultCoords.get(n.id) || { x: 0, y: 0, colIdx: 0, rowIdx: 0 };
      const custom = state.customPositions.get(n.id);
      const x = custom ? custom.x : def.x;
      const y = custom ? custom.y : def.y;
      state.posById.set(n.id, {
        x,
        y,
        defaultX: def.x,
        defaultY: def.y,
        colIdx: def.colIdx,
        rowIdx: def.rowIdx,
        node: n,
        groupEl: null,
        rectEl: null,
      });
    });

    recomputeBounds();

    const styles = getComputedStyle(document.documentElement);
    const nodeBg = styles.getPropertyValue("--node-bg").trim() || "#ffffff";
    const nodeStroke = styles.getPropertyValue("--node-stroke").trim() || "#cbd5e1";
    const textMain = styles.getPropertyValue("--text-main").trim() || "#0f172a";
    const textSub = styles.getPropertyValue("--text-subtle").trim() || "#64748b";

    // 1. Δημιουργία ομάδας ακμών (με υποστήριξη animated flow & γρήγορου 60fps geometry update)
    const edgesGroup = createSVG("g");
    state.edgesGroupEl = edgesGroup;
    viewportGroup.appendChild(edgesGroup);
    buildEdgeElements();
    updateEdgePositionsFast();

    // 2. Δημιουργία ομάδας κόμβων (με staggered entrance animation & smart neighbor hover)
    const nodesGroup = createSVG("g");
    state.posById.forEach((entry) => {
      const { x, y, colIdx, rowIdx, node } = entry;
      const accent = colorForNode(node);
      const isSelected = state.selectedNodeId === node.id;

      const classes = ["graph-node"];
      const shouldPopIn = animateEntrance && !prefersReducedMotion() && (!existingNodeIds || !existingNodeIds.has(node.id));
      if (shouldPopIn) {
        classes.push("node-enter");
      }
      if (isSelected) {
        classes.push("is-selected");
      }

      const staggerMs = Math.min(340, colIdx * 55 + rowIdx * 18);
      const g = createSVG("g", {
        class: classes.join(" "),
        transform: `translate(${x}, ${y})`,
        style: `cursor: grab; --stagger: ${staggerMs}ms;`,
      });

      // Εσωτερικό group για CSS scale/pop animations ώστε να μη συγκρούεται με το SVG translate(x,y)
      const inner = createSVG("g", { class: "node-card-inner" });

      const rect = createSVG("rect", {
        class: "node-rect",
        x: 0,
        y: 0,
        width: NODE_WIDTH,
        height: NODE_HEIGHT,
        rx: 10,
        fill: nodeBg,
        stroke: isSelected ? accent : nodeStroke,
        "stroke-width": isSelected ? "2.5" : "1.3",
      });
      inner.appendChild(rect);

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
      inner.appendChild(stripe);

      const typeTxt = createSVG("text", {
        x: 14,
        y: 19,
        fill: accent,
        "font-size": "9.5",
        "font-weight": "700",
        "letter-spacing": "0.5",
      });
      typeTxt.textContent = node.type;
      inner.appendChild(typeTxt);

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
        inner.appendChild(bRect);
        inner.appendChild(bLbl);
      }

      const titleTxt = createSVG("text", {
        x: 14,
        y: 38,
        fill: textMain,
        "font-size": "12.5",
        "font-weight": "700",
      });
      titleTxt.textContent = truncateText(node.label, 24);
      inner.appendChild(titleTxt);

      if (node.sublabel) {
        const subTxt = createSVG("text", {
          x: 14,
          y: 53,
          fill: textSub,
          "font-size": "10.5",
        });
        subTxt.textContent = truncateText(node.sublabel, 28);
        inner.appendChild(subTxt);
      }

      g.appendChild(inner);

      // Αφαίρεση κλάσης node-enter μετά το πέρας του αρχικού pop-in ώστε το hover transform να δουλεύει ελεύθερα
      if (animateEntrance && !prefersReducedMotion()) {
        setTimeout(() => g.classList.remove("node-enter"), staggerMs + 420);
      }

      // Smart Neighbor Highlight στο hover
      g.addEventListener("mouseenter", () => {
        if (state.draggingNodeId || state.isPanningCanvas) return;
        state.hoveredNodeId = node.id;
        applyHoverHighlight(node.id);
      });
      g.addEventListener("mouseleave", () => {
        if (state.draggingNodeId) return;
        state.hoveredNodeId = null;
        clearHoverHighlight();
      });

      // Έναρξη drag ή click στον κόμβο
      g.addEventListener("mousedown", (ev) => {
        if (ev.button !== 0) return;
        ev.stopPropagation();
        cancelCameraAnimations();
        state.draggingNodeId = node.id;
        state.nodeStartMouseX = ev.clientX;
        state.nodeStartMouseY = ev.clientY;
        state.nodeOrigX = entry.x;
        state.nodeOrigY = entry.y;
        state.nodeDragMoved = false;
        g.style.cursor = "grabbing";
        g.classList.add("is-dragging");
      });

      nodesGroup.appendChild(g);
    });
    viewportGroup.appendChild(nodesGroup);

    if (autoFit) {
      fitGraphToViewport(animateCamera);
    } else {
      applyTransform();
    }
  }

  // Κατασκευή των SVG στοιχείων ακμών μία φορά ανά render (ώστε το dragging & τα animations να τρέχουν στα 60fps χωρίς DOM thrashing)
  function buildEdgeElements() {
    if (!state.edgesGroupEl || !state.currentGraph) return;
    state.edgesGroupEl.innerHTML = "";
    state.edgeRefs = [];

    const edges = state.currentGraph.edges || [];
    const styles = getComputedStyle(document.documentElement);
    const surfaceBg = styles.getPropertyValue("--bg-surface").trim() || "#ffffff";

    edges.forEach((ed) => {
      const bundle = createSVG("g", { class: "edge-bundle" });
      const edgeColor = colorForEdgeKind(ed.kind);
      const markerId = markerForEdgeKind(ed.kind);

      const basePath = createSVG("path", {
        fill: "none",
        stroke: edgeColor,
        "stroke-width": ed.kind === "valid" || ed.kind === "pivot" ? "2.3" : "1.85",
        "marker-end": `url(#${markerId})`,
        opacity: ed.kind === "untested" ? "0.75" : "0.88",
      });
      if (ed.kind === "untested") {
        basePath.setAttribute("stroke-dasharray", "6 5");
      }
      bundle.appendChild(basePath);

      // Προσθήκη διακριτικού directional flow overlay σε ενεργές διαδρομές (pivot, valid, attack)
      let flowPath = null;
      if (ed.kind === "pivot" || ed.kind === "valid" || ed.kind === "attack") {
        flowPath = createSVG("path", {
          class: "edge-flow-overlay",
          fill: "none",
          stroke: "#ffffff",
          "stroke-width": "1.6",
          opacity: "0.55",
        });
        bundle.appendChild(flowPath);
      }

      let pillEl = null;
      let txtEl = null;
      let lblWidth = 0;
      if (ed.label) {
        lblWidth = Math.min(185, Math.max(54, ed.label.length * 6.4 + 14));
        pillEl = createSVG("rect", {
          width: lblWidth,
          height: 18,
          rx: 5,
          fill: surfaceBg,
          stroke: edgeColor,
          "stroke-width": "1",
          opacity: "0.95",
        });
        txtEl = createSVG("text", {
          "text-anchor": "middle",
          fill: edgeColor,
          "font-size": "10",
          "font-weight": "600",
          "font-family": "ui-monospace, SFMono-Regular, Consolas, monospace",
        });
        txtEl.textContent = truncateText(ed.label, 27);
        bundle.appendChild(pillEl);
        bundle.appendChild(txtEl);
      }

      state.edgesGroupEl.appendChild(bundle);
      state.edgeRefs.push({
        edge: ed,
        bundleEl: bundle,
        basePath,
        flowPath,
        pillEl,
        txtEl,
        lblWidth,
      });
    });
  }

  // Ταχύτατη ενημέρωση συντεταγμένων Bezier καμπυλών σε O(E) χωρίς ανακατασκευή DOM
  function updateEdgePositionsFast() {
    state.edgeRefs.forEach((ref) => {
      const src = state.posById.get(ref.edge.source);
      const dst = state.posById.get(ref.edge.target);
      if (!src || !dst) return;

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

      const dAttr = `M ${x1} ${y1} C ${cx1} ${y1}, ${cx2} ${y2}, ${x2} ${y2}`;
      ref.basePath.setAttribute("d", dAttr);
      if (ref.flowPath) {
        ref.flowPath.setAttribute("d", dAttr);
      }

      if (ref.pillEl && ref.txtEl) {
        const midX = (x1 + x2) / 2;
        const midY = (y1 + y2) / 2 - 6;
        ref.pillEl.setAttribute("x", midX - ref.lblWidth / 2);
        ref.pillEl.setAttribute("y", midY - 10);
        ref.txtEl.setAttribute("x", midX);
        ref.txtEl.setAttribute("y", midY + 3);
      }
    });
  }

  function applyHoverHighlight(focusId) {
    const neighborNodes = new Set([focusId]);
    state.edgeRefs.forEach((ref) => {
      const connected = ref.edge.source === focusId || ref.edge.target === focusId;
      if (connected) {
        neighborNodes.add(ref.edge.source);
        neighborNodes.add(ref.edge.target);
        ref.bundleEl.classList.remove("is-dimmed");
      } else {
        ref.bundleEl.classList.add("is-dimmed");
      }
    });

    state.posById.forEach((entry, id) => {
      if (!entry.groupEl) return;
      entry.groupEl.classList.toggle("is-dimmed", !neighborNodes.has(id));
    });
  }

  function clearHoverHighlight() {
    state.edgeRefs.forEach((ref) => ref.bundleEl.classList.remove("is-dimmed"));
    state.posById.forEach((entry) => {
      if (entry.groupEl) entry.groupEl.classList.remove("is-dimmed");
    });
  }

  // Ομαλή επιστροφή κόμβων στις αυτόματες θέσεις τους όταν πατιέται το Auto-Layout
  function animateAutoLayoutReset() {
    if (!state.currentGraph || state.posById.size === 0) return;
    state.customPositions.clear();

    if (prefersReducedMotion()) {
      renderGraph(state.currentGraph, true, false, false);
      return;
    }

    if (state.layoutAnimFrame) {
      cancelAnimationFrame(state.layoutAnimFrame);
    }

    const snapshots = [];
    state.posById.forEach((entry) => {
      snapshots.push({
        entry,
        fromX: entry.x,
        fromY: entry.y,
        toX: entry.defaultX,
        toY: entry.defaultY,
      });
    });

    const duration = 360;
    const startTime = performance.now();

    function step(now) {
      const t = Math.min(1, (now - startTime) / duration);
      const eased = easeOutCubic(t);

      snapshots.forEach((s) => {
        s.entry.x = s.fromX + (s.toX - s.fromX) * eased;
        s.entry.y = s.fromY + (s.toY - s.fromY) * eased;
        if (s.entry.groupEl) {
          s.entry.groupEl.setAttribute("transform", `translate(${s.entry.x}, ${s.entry.y})`);
        }
      });
      updateEdgePositionsFast();

      if (t < 1) {
        state.layoutAnimFrame = requestAnimationFrame(step);
      } else {
        state.layoutAnimFrame = null;
        recomputeBounds();
        fitGraphToViewport(true);
      }
    }

    state.layoutAnimFrame = requestAnimationFrame(step);
  }

  function updateSelectedNodeOutlines() {
    const styles = getComputedStyle(document.documentElement);
    const nodeStroke = styles.getPropertyValue("--node-stroke").trim() || "#cbd5e1";
    state.posById.forEach((entry) => {
      if (!entry.rectEl || !entry.groupEl) return;
      const isSel = state.selectedNodeId === entry.node.id;
      const accent = colorForNode(entry.node);
      entry.rectEl.setAttribute("stroke", isSel ? accent : nodeStroke);
      entry.rectEl.setAttribute("stroke-width", isSel ? "2.5" : "1.3");
      entry.groupEl.classList.toggle("is-selected", isSel);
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
  // Canvas Panning, Per-Node Dragging & Smooth Wheel Zoom
  // ============================================================================
  function fitGraphToViewport(animate = true) {
    recomputeBounds();
    const rect = graphSvg.getBoundingClientRect();
    const w = Math.max(300, rect.width);
    const h = Math.max(250, rect.height);
    const gw = Math.max(100, state.graphBounds.maxX - state.graphBounds.minX);
    const gh = Math.max(100, state.graphBounds.maxY - state.graphBounds.minY);

    const pad = 90;
    const scaleX = (w - pad * 2) / gw;
    const scaleY = (h - pad * 2) / gh;
    const targetScale = Math.min(1.25, Math.max(0.35, Math.min(scaleX, scaleY)));
    const targetPanX = (w - gw * targetScale) / 2 - state.graphBounds.minX * targetScale;
    const targetPanY = (h - gh * targetScale) / 2 - state.graphBounds.minY * targetScale;

    if (animate === true) {
      animateViewportTo(targetPanX, targetPanY, targetScale, 360);
    } else {
      cancelCameraAnimations();
      state.panX = targetPanX;
      state.panY = targetPanY;
      state.scale = targetScale;
      applyTransform();
    }
  }

  function applyTransform() {
    viewportGroup.setAttribute("transform", `translate(${state.panX}, ${state.panY}) scale(${state.scale})`);
  }

  graphSvg.addEventListener("mousedown", (ev) => {
    if (ev.button !== 0) return;
    cancelCameraAnimations();
    state.isPanningCanvas = true;
    state.panStartX = ev.clientX - state.panX;
    state.panStartY = ev.clientY - state.panY;
  });

  window.addEventListener("mousemove", (ev) => {
    if (state.draggingNodeId) {
      const dxScreen = ev.clientX - state.nodeStartMouseX;
      const dyScreen = ev.clientY - state.nodeStartMouseY;
      const entry = state.posById.get(state.draggingNodeId);
      if (!state.nodeDragMoved && Math.hypot(dxScreen, dyScreen) > 5) {
        state.nodeDragMoved = true;
        if (entry && entry.groupEl && entry.groupEl.parentNode) {
          entry.groupEl.parentNode.appendChild(entry.groupEl);
        }
      }
      if (state.nodeDragMoved && entry && entry.groupEl) {
        entry.x = state.nodeOrigX + dxScreen / state.scale;
        entry.y = state.nodeOrigY + dyScreen / state.scale;
        entry.groupEl.setAttribute("transform", `translate(${entry.x}, ${entry.y})`);
        state.customPositions.set(state.draggingNodeId, { x: entry.x, y: entry.y });
        updateEdgePositionsFast();
      }
      return;
    }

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
        entry.groupEl.classList.remove("is-dragging");
      }
      state.draggingNodeId = null;
      state.nodeDragMoved = false;

      if (wasDragged) {
        recomputeBounds();
      } else {
        state.selectedNodeId = clickedOrDraggedId;
        updateSelectedNodeOutlines();
        openInspector(clickedOrDraggedId);
      }
    }
    state.isPanningCanvas = false;
  });

  // Smooth Wheel / Trackpad Zoom με damping interpolation
  graphSvg.addEventListener("wheel", (ev) => {
    ev.preventDefault();
    if (state.camAnimFrame) {
      cancelAnimationFrame(state.camAnimFrame);
      state.camAnimFrame = null;
    }
    if (!state.wheelAnimFrame) {
      state.wheelTargetPanX = state.panX;
      state.wheelTargetPanY = state.panY;
      state.wheelTargetScale = state.scale;
    }

    const zoomIntensity = Math.min(0.22, Math.max(0.06, Math.abs(ev.deltaY) * 0.0012));
    const factor = ev.deltaY < 0 ? 1 + zoomIntensity : 1 / (1 + zoomIntensity);
    const nextScale = Math.min(2.6, Math.max(0.25, state.wheelTargetScale * factor));
    const rect = graphSvg.getBoundingClientRect();
    const mx = ev.clientX - rect.left;
    const my = ev.clientY - rect.top;

    state.wheelTargetPanX = mx - ((mx - state.wheelTargetPanX) / state.wheelTargetScale) * nextScale;
    state.wheelTargetPanY = my - ((my - state.wheelTargetPanY) / state.wheelTargetScale) * nextScale;
    state.wheelTargetScale = nextScale;

    if (prefersReducedMotion()) {
      state.panX = state.wheelTargetPanX;
      state.panY = state.wheelTargetPanY;
      state.scale = state.wheelTargetScale;
      applyTransform();
      return;
    }

    if (!state.wheelAnimFrame) {
      const smoothZoomStep = () => {
        const lerp = 0.28;
        state.panX += (state.wheelTargetPanX - state.panX) * lerp;
        state.panY += (state.wheelTargetPanY - state.panY) * lerp;
        state.scale += (state.wheelTargetScale - state.scale) * lerp;
        applyTransform();

        const done =
          Math.abs(state.wheelTargetScale - state.scale) < 0.0008 &&
          Math.abs(state.wheelTargetPanX - state.panX) < 0.25 &&
          Math.abs(state.wheelTargetPanY - state.panY) < 0.25;

        if (done) {
          state.panX = state.wheelTargetPanX;
          state.panY = state.wheelTargetPanY;
          state.scale = state.wheelTargetScale;
          applyTransform();
          state.wheelAnimFrame = null;
        } else {
          state.wheelAnimFrame = requestAnimationFrame(smoothZoomStep);
        }
      };
      state.wheelAnimFrame = requestAnimationFrame(smoothZoomStep);
    }
  }, { passive: false });

  // ============================================================================
  // Right Side-Panel (Slide-In Inspector Drawer)
  // ============================================================================
  async function openInspector(nodeId) {
    try {
      const res = await apiFetch(`/api/node?id=${encodeURIComponent(nodeId)}`);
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
        addQuickBtn("View Blast Radius", () => loadLens("blast-radius", { id: d.id }, d.id));
      }

      let html = "";

      // 1-Click Host Access Level & Multi-Hop Route Commands
      if (d.type === "HOST") {
        const curAcc = String((d.properties && d.properties.access_level) || "NONE").toUpperCase();
        html += `<div class="insp-section"><h4>Host Access Level (1-Click Triage)</h4><div class="triage-bar">`;
        ["NONE", "USER_SHELL", "LOCAL_ADMIN", "SYSTEM_ROOT"].forEach((lvl) => {
          const activeCls = curAcc === lvl ? (lvl === "NONE" ? "active-oos" : "active-verified") : "";
          html += `<button class="triage-pill ${activeCls}" data-triage-action="set_access" data-target-id="${escapeHTML(d.id)}" data-value="${lvl}">${lvl}</button>`;
        });
        html += `</div></div>`;

        if (d.route) {
          html += `<div class="insp-section"><h4>Pivot Route &amp; Ready Commands</h4>`;
          html += `<div class="mini-card"><div class="mini-sub">${escapeHTML(d.route.chain_summary || "")}</div>`;
          if (d.route.proxychains_entries && d.route.proxychains_entries.length > 0) {
            const pcBlock = d.route.proxychains_entries.join("\\n");
            html += `
              <div class="cmd-copy-row">
                <span class="cmd-copy-code">${escapeHTML(d.route.proxychains_entries.join(" -> "))}</span>
                <button class="copy-mini-btn" data-copy-text="${escapeHTML(pcBlock)}">Copy ProxyList</button>
              </div>`;
          }
          if (d.route.recommended_nmap) {
            html += `
              <div class="cmd-copy-row">
                <span class="cmd-copy-code">${escapeHTML(d.route.recommended_nmap)}</span>
                <button class="copy-mini-btn" data-copy-text="${escapeHTML(d.route.recommended_nmap)}">Copy</button>
              </div>`;
          }
          if (d.route.recommended_nxc) {
            html += `
              <div class="cmd-copy-row">
                <span class="cmd-copy-code">${escapeHTML(d.route.recommended_nxc)}</span>
                <button class="copy-mini-btn" data-copy-text="${escapeHTML(d.route.recommended_nxc)}">Copy</button>
              </div>`;
          }
          html += `</div></div>`;
        }
      }

      // 1-Click Finding Status Lattice Triage (όταν επιλέγεται απευθείας FINDING κόμβος)
      if (d.type === "FINDING") {
        const curSt = String(d.finding_status || "DISCOVERED").toUpperCase();
        html += `<div class="insp-section"><h4>Analyst Triage (State Lattice)</h4><div class="triage-bar">`;
        html += renderFindingTriageButtons(d.id, curSt);
        html += `</div></div>`;
      }

      const propKeys = Object.keys(d.properties || {});
      if (propKeys.length > 0) {
        html += `<div class="insp-section"><h4>Node Properties</h4><table class="kv-table">`;
        propKeys.forEach((k) => {
          const val = typeof d.properties[k] === "object" ? JSON.stringify(d.properties[k]) : String(d.properties[k]);
          html += `<tr><td>${escapeHTML(k)}</td><td>${escapeHTML(val)}</td></tr>`;
        });
        html += `</table></div>`;
      }

      if (d.services && d.services.length > 0) {
        html += `<div class="insp-section"><h4>Open Ports &amp; Services (${d.services.length})</h4>`;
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
        html += `<div class="insp-section"><h4>Associated Findings (${d.findings.length})</h4>`;
        d.findings.forEach((f) => {
          const curSt = String(f.Status || "DISCOVERED").toUpperCase();
          html += `
            <div class="mini-card">
              <div class="mini-card-head">
                <span>[${escapeHTML(f.Severity.toUpperCase())}] ${escapeHTML(f.Title)}</span>
              </div>
              <div class="mini-sub">${escapeHTML(f.Category)} • ${escapeHTML(curSt)} • ${escapeHTML(f.FindingID)}</div>
              <div class="triage-bar">${renderFindingTriageButtons(f.FindingID, curSt)}</div>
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
        html += `<div class="insp-section"><h4>Graph Relations (${d.relations.length})</h4>`;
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
        html += `<div class="insp-section"><h4>Evidence Trail</h4>`;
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
      bindInspectorInteractiveButtons(nodeId);
      sidePanel.classList.remove("hidden", "panel-closed");
    } catch (_) {}
  }

  function renderFindingTriageButtons(findingId, curStatus) {
    const verCls = curStatus === "VERIFIED" ? "active-verified" : "";
    const fpCls = curStatus === "FALSE_POSITIVE" ? "active-fp" : "";
    const oosCls = curStatus === "OUT_OF_SCOPE" ? "active-oos" : "";
    const fid = escapeHTML(findingId);
    return `
      <button class="triage-pill ${verCls}" data-triage-action="set_status" data-target-id="${fid}" data-value="VERIFIED">&#10003; Verify</button>
      <button class="triage-pill ${fpCls}" data-triage-action="set_status" data-target-id="${fid}" data-value="FALSE_POSITIVE">&#10007; False Positive</button>
      <button class="triage-pill ${oosCls}" data-triage-action="set_status" data-target-id="${fid}" data-value="OUT_OF_SCOPE">&#8856; Out of Scope</button>
    `;
  }

  function bindInspectorInteractiveButtons(inspectedNodeId) {
    inspBody.querySelectorAll("[data-copy-text]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const raw = btn.getAttribute("data-copy-text").replace(/\\n/g, "\n");
        try {
          await navigator.clipboard.writeText(raw);
          showToast("Command copied to clipboard");
        } catch (_) {
          showToast(raw);
        }
      });
    });

    inspBody.querySelectorAll("[data-triage-action]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const action = btn.getAttribute("data-triage-action");
        const targetId = btn.getAttribute("data-target-id");
        const value = btn.getAttribute("data-value");
        try {
          const resp = await apiFetch("/api/triage", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ action, target_id: targetId, value, note: "Updated via Rakos Graph UI" }),
          });
          const out = await resp.json();
          if (!resp.ok) {
            showToast(out.error || "Triage update failed");
            return;
          }
          showToast(`Updated ${targetId} -> ${value}`);
          await loadMeta();
          await refreshCurrentLensInPlace(false);
          openInspector(inspectedNodeId);
        } catch (_) {
          showToast("Failed to reach Rakos triage endpoint");
        }
      });
    });
  }

  function closeInspector() {
    sidePanel.classList.add("panel-closed");
    state.selectedNodeId = null;
    updateSelectedNodeOutlines();
  }

  function addQuickBtn(label, onClick) {
    const b = document.createElement("button");
    b.className = "icon-btn";
    b.textContent = label;
    b.addEventListener("click", onClick);
    inspQuickActions.appendChild(b);
  }

  // ============================================================================
  // Export 2x HiDPI PNG directly to evidence/ folder (clean static snapshot)
  // ============================================================================
  async function saveGraphToEvidencePNG() {
    if (!state.currentGraph || !state.currentGraph.nodes || state.currentGraph.nodes.length === 0) {
      showToast("No active graph to export");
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
    // Αφαίρεση live animation overlays/dimming ώστε το PNG αναφοράς να είναι κρυστάλλινο
    clonedSvg.querySelectorAll(".edge-flow-overlay").forEach((el) => el.remove());
    clonedSvg.querySelectorAll(".is-dimmed, .node-enter").forEach((el) => {
      el.classList.remove("is-dimmed", "node-enter");
    });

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
        const resp = await apiFetch("/api/save-evidence", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ filename: fname, data_url: dataURL }),
        });
        const out = await resp.json();
        if (resp.ok) {
          showToast(`Saved to: ${out.saved_path}`);
        } else {
          showToast(out.error || "Failed to save PNG");
        }
      } catch (_) {
        showToast("Error saving PNG");
      }
    };
    img.src = url;
  }

  // ============================================================================
  // Helper Functions & Event Listeners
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
    cancelCameraAnimations();
    workspaceView.classList.add("hidden");
    topbar.classList.add("hidden");
    landingView.classList.remove("hidden");
    loadMeta();
  });

  document.getElementById("btnAutoLayout").addEventListener("click", animateAutoLayoutReset);
  document.getElementById("btnFit").addEventListener("click", () => fitGraphToViewport(true));
  document.getElementById("btnSaveEvidence").addEventListener("click", saveGraphToEvidencePNG);
  document.getElementById("btnThemeToggle").addEventListener("click", toggleTheme);
  document.getElementById("btnThemeLanding").addEventListener("click", toggleTheme);
  document.getElementById("btnClosePanel").addEventListener("click", closeInspector);

  // ============================================================================
  // 1-Click Suggestions Queue Triage & Report Export (Bidirectional UI)
  // ============================================================================
  function updateSuggestionsBadges(count) {
    [sugCountBadge, sugCountLanding].forEach((el) => {
      if (!el) return;
      el.textContent = String(count);
      el.classList.toggle("hidden", count <= 0);
    });
  }

  async function openSuggestionsModal(forceRescan = true) {
    if (!suggestionsModal || !sugListBody) return;
    suggestionsModal.classList.remove("hidden");
    sugListBody.innerHTML = `<div class="mini-sub">Scanning workspace review queue...</div>`;
    await loadSuggestionsList(forceRescan);
  }

  function closeSuggestionsModal() {
    if (suggestionsModal) {
      suggestionsModal.classList.add("hidden");
    }
  }

  async function loadSuggestionsList(rescan = false) {
    if (!sugListBody) return;
    try {
      const url = rescan ? "/api/suggestions" : "/api/suggestions?scan=0";
      const res = await apiFetch(url);
      const data = await res.json();
      if (!res.ok) {
        sugListBody.innerHTML = `<div class="mini-sub">${escapeHTML(data.error || "Failed to load queue")}</div>`;
        return;
      }
      const items = data.items || [];
      updateSuggestionsBadges(data.pending_count || 0);
      if (items.length === 0) {
        sugListBody.innerHTML = `<div class="sug-empty">No pending items in review queue.</div>`;
        return;
      }
      let html = "";
      items.forEach((it) => {
        const tgt = it.target_hint ? `Target: ${escapeHTML(it.target_hint)}` : "Target: (use default above)";
        html += `
          <div class="sug-item-card">
            <div class="sug-item-top">
              <span class="node-type-pill">${escapeHTML(String(it.kind || "loot").toUpperCase())}</span>
              <span class="mini-sub">${escapeHTML(it.id)} • ${tgt}</span>
            </div>
            <div class="sug-item-preview">${escapeHTML(it.preview || "")}</div>
            <div class="mini-sub">Source: ${escapeHTML(it.source_file || "-")}</div>
            <div class="triage-bar">
              <button class="triage-pill active-verified" data-sug-act="accept" data-sug-id="${escapeHTML(it.id)}">&#10003; Accept</button>
              <button class="triage-pill active-fp" data-sug-act="reject" data-sug-id="${escapeHTML(it.id)}">&#10007; Reject</button>
            </div>
          </div>`;
      });
      sugListBody.innerHTML = html;

      sugListBody.querySelectorAll("[data-sug-act]").forEach((btn) => {
        btn.addEventListener("click", () => {
          performSuggestionAction(btn.getAttribute("data-sug-act"), btn.getAttribute("data-sug-id"));
        });
      });
    } catch (_) {
      sugListBody.innerHTML = `<div class="mini-sub">Unable to query /api/suggestions</div>`;
    }
  }

  async function performSuggestionAction(action, id = "") {
    const target = sugTargetInput ? sugTargetInput.value.trim() : "";
    try {
      const res = await apiFetch("/api/suggestions/action", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action, id, target }),
      });
      const out = await res.json();
      if (!res.ok) {
        showToast(out.error || "Action failed (set a Target IP above if required)");
        return;
      }
      updateSuggestionsBadges(out.pending_count || 0);
      showToast(`Queue updated (${out.changed || 0} item(s))`);
      await loadSuggestionsList(false);
      await loadMeta();
      if (state.currentLens) {
        await refreshCurrentLensInPlace(false);
      }
    } catch (_) {
      showToast("Failed to reach suggestion triage endpoint");
    }
  }

  async function exportMarkdownReport() {
    try {
      const res = await apiFetch("/api/export-report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ verified_only: false }),
      });
      const out = await res.json();
      if (!res.ok) {
        showToast(out.error || "Report export failed");
        return;
      }
      if (out.markdown) {
        const blob = new Blob([out.markdown], { type: "text/markdown;charset=utf-8" });
        const dlUrl = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = dlUrl;
        a.download = "report.md";
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(dlUrl);
      }
      showToast(`Exported report -> ${out.saved_path}`);
    } catch (_) {
      showToast("Error exporting report");
    }
  }

  const btnSuggestions = document.getElementById("btnSuggestions");
  const btnSuggestionsLanding = document.getElementById("btnSuggestionsLanding");
  const btnCloseSuggestions = document.getElementById("btnCloseSuggestions");
  const btnAcceptAllSug = document.getElementById("btnAcceptAllSug");
  const btnRefreshSug = document.getElementById("btnRefreshSug");
  const btnExportReport = document.getElementById("btnExportReport");

  if (btnSuggestions) btnSuggestions.addEventListener("click", () => openSuggestionsModal(true));
  if (btnSuggestionsLanding) btnSuggestionsLanding.addEventListener("click", () => openSuggestionsModal(true));
  if (btnCloseSuggestions) btnCloseSuggestions.addEventListener("click", closeSuggestionsModal);
  if (btnAcceptAllSug) btnAcceptAllSug.addEventListener("click", () => performSuggestionAction("accept_all"));
  if (btnRefreshSug) btnRefreshSug.addEventListener("click", () => loadSuggestionsList(true));
  if (btnExportReport) btnExportReport.addEventListener("click", exportMarkdownReport);
  if (suggestionsModal) {
    suggestionsModal.addEventListener("click", (ev) => {
      if (ev.target === suggestionsModal) closeSuggestionsModal();
    });
  }

  if (btnLiveSync) {
    btnLiveSync.addEventListener("click", () => {
      state.liveSyncEnabled = !state.liveSyncEnabled;
      btnLiveSync.classList.toggle("active", state.liveSyncEnabled);
      showToast(state.liveSyncEnabled ? "Live Auto-Sync enabled" : "Live Auto-Sync paused");
    });
  }

  if (blastPrincipalSelect) {
    blastPrincipalSelect.addEventListener("change", () => {
      const selId = blastPrincipalSelect.value;
      if (selId) {
        loadLens("blast-radius", { id: selId }, selId);
      }
    });
  }

  initTheme();
  bindSearchBox(heroSearchInput, heroSearchDropdown);
  bindSearchBox(topSearchInput, topSearchDropdown);
  loadMeta();
  setInterval(pollLiveChanges, 2500);
})();
