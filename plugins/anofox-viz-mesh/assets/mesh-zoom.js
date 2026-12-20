// quack-mesh topology plugin: pan, zoom, minimap, and interactive click inspector
// for anofox_plot_mesh drawings.
// - Clicking a node (.qm-node) opens an inspector panel with:
//     1) Node Details (ID, zone, status, endpoint, discovery, RTT/hops, fingerprint, auth, TLS, writes)
//     2) Available Data on Node (schema.table + columns)
// - Clicking an edge (.qm-edge) opens an inspector panel with:
//     1) Network Connection (endpoints, status, RTT, Mbps, discovery, type)
//     2) Tunnel (backend, secret name, remote URI behind tunnel)
//     3) Authentication & Authorization (transport security, AuthN, AuthZ)
// Clicking empty SVG space, the close button, or pressing Escape dismisses the panel.

const MAX_K = 4;
const MINI_W = 172;
const MINI_H = 98;
const SVGNS = "http://www.w3.org/2000/svg";
let seq = 0;

export function zoomAt(v, f, px, py, minK) {
  const k = Math.min(MAX_K, Math.max(minK, v.k * f));
  const r = k / v.k;
  return { k, x: px - (px - v.x) * r, y: py - (py - v.y) * r };
}

export function fitK(w, h, pw, ph) {
  return Math.min(1, pw / w, ph / h);
}

export function fitView(w, h, pw, ph) {
  const k = fitK(w, h, pw, ph);
  return { k, x: (pw - w * k) / 2, y: (ph - h * k) / 2 };
}

export function clampView(v, w, h, pw, ph) {
  const margin = 40;
  const lo = (size, panel) => Math.min(margin - size * v.k, (panel - size * v.k) / 2);
  const hi = (size, panel) => Math.max(panel - margin, (panel - size * v.k) / 2);
  const c = (x, size, panel) => Math.min(hi(size, panel), Math.max(lo(size, panel), x));
  return { k: v.k, x: c(v.x, w, pw), y: c(v.y, h, ph) };
}

export function visible(v, pw, ph) {
  return { x: -v.x / v.k, y: -v.y / v.k, w: pw / v.k, h: ph / v.k };
}

export function escHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function kvRow(label, value, mono = false) {
  const valStr = value === null || value === undefined || value === "" ? "\u2014" : String(value);
  const cls = mono ? ' class="qm-insp-mono"' : "";
  return `<tr><th>${escHtml(label)}</th><td${cls}>${escHtml(valStr)}</td></tr>`;
}

function formatTunnelBackend(backend) {
  const b = String(backend || "").trim().toLowerCase();
  if (b === "tailscale") return "Tailscale WireGuard";
  if (b === "netbird") return "NetBird WireGuard";
  if (b === "ssh") return "OpenSSH";
  return "None (Direct)";
}

function formatEdgeType(style) {
  const s = String(style || "").trim().toLowerCase();
  if (s === "flow") return "Active Query Flow";
  if (s === "dashed") return "Tunneled / Backup Link";
  return "P2P Link";
}

export function formatNodeInspector(d) {
  const title = d.title || d.id || "Node";
  const status = String(d.status || "ok").toUpperCase();
  const statusCls = status === "BAD" || status === "REVOKED" ? "bad" : status === "WARN" || status === "PENDING" ? "warn" : "ok";
  const rttStr = typeof d.rtt_ms === "number" && d.rtt_ms > 0 ? `${d.rtt_ms.toFixed(1)} ms` : "\u2014";
  const hopsStr = typeof d.hops === "number" && d.hops >= 0 ? String(d.hops) : "\u2014";
  const tlsStr = d.tls === true ? "Enabled" : d.tls === false ? "Disabled" : "\u2014";
  const writesStr = d.writes_allowed === true ? "Writes allowed" : d.writes_allowed === false ? "Read-only (default)" : "\u2014";

  const nodeRows = [
    kvRow("Node ID", d.id, true),
    kvRow("Zone", d.zone),
    kvRow("Status", status),
    kvRow("Endpoint", d.endpoint, true),
    kvRow("Discovery", d.source),
    kvRow("Latency / Hops", `${rttStr} / ${hopsStr}`),
    kvRow("Ed25519 FP", d.fingerprint, true),
    kvRow("Auth Mode", d.auth_mode),
    kvRow("TLS", tlsStr),
    kvRow("Writes Policy", writesStr),
  ].join("");

  const tables = Array.isArray(d.available_data) ? d.available_data : [];
  let dataHtml;
  if (tables.length === 0) {
    dataHtml = '<p class="qm-insp-empty">No local user tables exposed (or remote catalog not yet cached).</p>';
  } else {
    const items = tables
      .map((t) => {
        const fq = t.schema ? `${t.schema}.${t.table}` : String(t.table || "");
        const cols = Array.isArray(t.columns) ? t.columns.join(", ") : "";
        const rowInfo = typeof t.row_count === "number" ? ` <span class="qm-insp-muted">(${escHtml(t.row_count)} rows)</span>` : "";
        return `<li class="qm-insp-tbl"><div class="qm-insp-tbl-name">${escHtml(fq)}${rowInfo}</div>${
          cols ? `<div class="qm-insp-tbl-cols">${escHtml(cols)}</div>` : ""
        }</li>`;
      })
      .join("");
    dataHtml = `<ul class="qm-insp-data-list">${items}</ul>`;
  }

  return `<div class="qm-insp-head">
    <div>
      <div class="qm-insp-kicker">Node</div>
      <div class="qm-insp-title">${escHtml(title)} <span class="qm-insp-badge qm-insp-${statusCls}">${escHtml(status)}</span></div>
    </div>
    <button type="button" class="qm-insp-close" aria-label="Close inspector">\u00d7</button>
  </div>
  <div class="qm-insp-section">
    <div class="qm-insp-sec-title">1. Node Details</div>
    <table class="qm-insp-kv">${nodeRows}</table>
  </div>
  <div class="qm-insp-section">
    <div class="qm-insp-sec-title">2. Available Data on Node (${tables.length})</div>
    ${dataHtml}
  </div>`;
}

export function formatEdgeInspector(d) {
  const sep = String(d.style || "").toLowerCase() === "flow" ? "\u2192" : "\u2194";
  const status = String(d.status || "ok").toUpperCase();
  const statusCls = status === "BAD" ? "bad" : status === "WARN" ? "warn" : "ok";
  const rttStr = typeof d.rtt_ms === "number" && d.rtt_ms > 0 ? `${d.rtt_ms.toFixed(1)} ms` : "\u2014";
  const mbpsStr = typeof d.mbps === "number" && d.mbps > 0 ? `${d.mbps.toFixed(1)} Mbps` : "\u2014";

  const netRows = [
    kvRow("Endpoints", `${d.source || ""} ${sep} ${d.target || ""}`, true),
    kvRow("Endpoint URI", d.endpoint, true),
    kvRow("Status", status),
    kvRow("Latency", rttStr),
    kvRow("Throughput", mbpsStr),
    kvRow("Discovery", d.discovery),
    kvRow("Link Type", formatEdgeType(d.style)),
  ].join("");

  const tunnelRows = [
    kvRow("Backend", formatTunnelBackend(d.tunnel_backend)),
    kvRow("Secret Name", d.tunnel_name || "\u2014", true),
    kvRow("Remote URI", d.tunnel_remote_uri || "\u2014", true),
  ].join("");

  const authRows = [
    kvRow("Transport Security", d.transport_security),
    kvRow("Authentication", d.authentication),
    kvRow("Authorization", d.authorization),
  ].join("");

  return `<div class="qm-insp-head">
    <div>
      <div class="qm-insp-kicker">Connection</div>
      <div class="qm-insp-title">${escHtml(d.source || "")} ${sep} ${escHtml(d.target || "")} <span class="qm-insp-badge qm-insp-${statusCls}">${escHtml(status)}</span></div>
    </div>
    <button type="button" class="qm-insp-close" aria-label="Close inspector">\u00d7</button>
  </div>
  <div class="qm-insp-section">
    <div class="qm-insp-sec-title">1. Network Connection</div>
    <table class="qm-insp-kv">${netRows}</table>
  </div>
  <div class="qm-insp-section">
    <div class="qm-insp-sec-title">2. Tunnel</div>
    <table class="qm-insp-kv">${tunnelRows}</table>
  </div>
  <div class="qm-insp-section">
    <div class="qm-insp-sec-title">3. Authentication &amp; Authorization</div>
    <table class="qm-insp-kv">${authRows}</table>
  </div>`;
}

function el(name, attrs, parent) {
  const e = document.createElementNS(SVGNS, name);
  for (const [k, val] of Object.entries(attrs)) e.setAttribute(k, String(val));
  if (parent) parent.appendChild(e);
  return e;
}

function wire(g) {
  if (g.__qmZoom) return;
  g.__qmZoom = true;
  const svg = g.ownerSVGElement;
  if (!svg) return;
  const box = svg.viewBox && svg.viewBox.baseVal;
  const pw = box && box.width ? box.width : svg.clientWidth;
  const ph = box && box.height ? box.height : svg.clientHeight;
  const w = parseFloat(g.getAttribute("data-qm-w")) || pw;
  const h = parseFloat(g.getAttribute("data-qm-h")) || ph;
  const minK = fitK(w, h, pw, ph);
  let v = { k: 1, x: 0, y: 0 };

  // Ensure chart host can anchor the floating/docked inspector panel
  const host = svg.parentElement;
  let inspector = null;
  if (host) {
    if (getComputedStyle(host).position === "static") {
      host.style.position = "relative";
    }
    inspector = document.createElement("aside");
    inspector.className = "qm-inspector";
    inspector.hidden = true;
    inspector.setAttribute("aria-live", "polite");
    host.appendChild(inspector);
  }

  function clearSelection() {
    svg.querySelectorAll(".qm-selected, .qm-incident").forEach((node) => {
      node.classList.remove("qm-selected", "qm-incident");
    });
    if (inspector) {
      inspector.hidden = true;
      inspector.innerHTML = "";
    }
  }

  function showInspector(html) {
    if (!inspector) return;
    inspector.innerHTML = html;
    inspector.hidden = false;
    const btn = inspector.querySelector(".qm-insp-close");
    if (btn) {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        clearSelection();
      });
    }
  }

  function selectNode(nodeEl) {
    clearSelection();
    const raw = nodeEl.getAttribute("data-qm-node-detail");
    if (!raw) return;
    let detail;
    try {
      detail = JSON.parse(raw);
    } catch {
      return;
    }
    nodeEl.classList.add("qm-selected");
    const nid = detail.id;
    svg.querySelectorAll("g.qm-edge").forEach((edgeEl) => {
      if (edgeEl.getAttribute("data-edge-from") === nid || edgeEl.getAttribute("data-edge-to") === nid) {
        edgeEl.classList.add("qm-incident");
      }
    });
    showInspector(formatNodeInspector(detail));
  }

  function selectEdge(edgeEl) {
    clearSelection();
    const raw = edgeEl.getAttribute("data-qm-edge-detail");
    if (!raw) return;
    let detail;
    try {
      detail = JSON.parse(raw);
    } catch {
      return;
    }
    edgeEl.classList.add("qm-selected");
    const src = detail.source;
    const dst = detail.target;
    svg.querySelectorAll("g.qm-node").forEach((nodeEl) => {
      const id = nodeEl.getAttribute("data-node");
      if (id === src || id === dst) nodeEl.classList.add("qm-incident");
    });
    showInspector(formatEdgeInspector(detail));
  }

  let frame = null;
  {
    const inner = g.firstElementChild;
    if (inner && !inner.id) inner.id = "qm-mesh-" + ++seq;
    const m = Math.min(MINI_W / w, MINI_H / h);
    const mini = el(
      "g",
      { class: "qm-mini", transform: `translate(${pw - w * m - 10} ${ph - h * m - 10})` },
      svg
    );
    el(
      "rect",
      { x: -3, y: -3, width: w * m + 6, height: h * m + 6, rx: 4, class: "qm-mini-bg" },
      mini
    );
    if (inner) el("use", { href: "#" + inner.id, transform: `scale(${m})` }, mini);
    frame = el("rect", { class: "qm-mini-view" }, mini);
    mini.addEventListener("pointerdown", (e) => {
      e.stopPropagation();
      const p = toPanel(e);
      const t = mini.transform.baseVal.consolidate().matrix;
      const dx = (p.x - t.e) / m;
      const dy = (p.y - t.f) / m;
      set({ k: v.k, x: pw / 2 - dx * v.k, y: ph / 2 - dy * v.k });
    });
    mini.__m = m;
  }

  const bar = el("g", { class: "qm-bar", transform: `translate(10 ${ph - 32})` }, svg);
  [
    ["+", () => set(zoomAt(v, 1.4, pw / 2, ph / 2, minK))],
    ["\u2212", () => set(zoomAt(v, 1 / 1.4, pw / 2, ph / 2, minK))],
    ["\u2922", () => set(fitView(w, h, pw, ph))],
  ].forEach(([label, act], i) => {
    const b = el(
      "g",
      { class: "qm-btn", transform: `translate(${i * 26} 0)`, role: "button", tabindex: 0 },
      bar
    );
    el("rect", { width: 22, height: 22, rx: 4 }, b);
    const t = el("text", { x: 11, y: 15.5, "text-anchor": "middle" }, b);
    t.textContent = label;
    b.addEventListener("pointerdown", (e) => e.stopPropagation());
    b.addEventListener("click", (e) => {
      e.stopPropagation();
      act();
    });
  });

  function toPanel(e) {
    const ctm = svg.getScreenCTM();
    if (!ctm) return { x: 0, y: 0 };
    const p = new DOMPoint(e.clientX, e.clientY).matrixTransform(ctm.inverse());
    return { x: p.x, y: p.y };
  }

  function set(nv) {
    v = clampView(nv, w, h, pw, ph);
    g.setAttribute("transform", `translate(${v.x.toFixed(1)} ${v.y.toFixed(1)}) scale(${v.k.toFixed(4)})`);
    if (v.k < 0.75) g.setAttribute("data-qm-far", "");
    else g.removeAttribute("data-qm-far");
    if (frame) {
      const m = frame.parentNode.__m;
      const r = visible(v, pw, ph);
      const all = r.x <= 0.5 && r.y <= 0.5 && r.x + r.w >= w - 0.5 && r.y + r.h >= h - 0.5;
      frame.parentNode.style.display = all ? "none" : "";
      frame.setAttribute("x", (Math.max(0, r.x) * m).toFixed(1));
      frame.setAttribute("y", (Math.max(0, r.y) * m).toFixed(1));
      frame.setAttribute("width", (Math.min(w, r.x + r.w) - Math.max(0, r.x)) * m);
      frame.setAttribute("height", (Math.min(h, r.y + r.h) - Math.max(0, r.y)) * m);
    }
  }

  let drag = null;
  let dragged = false;
  svg.addEventListener("pointerdown", (e) => {
    if (e.button !== 0) return;
    const p = toPanel(e);
    drag = { px: p.x, py: p.y, v };
    dragged = false;
  });
  svg.addEventListener("pointermove", (e) => {
    if (!drag) return;
    const p = toPanel(e);
    const dx = p.x - drag.px;
    const dy = p.y - drag.py;
    if (!dragged && Math.hypot(dx, dy) < 4) return;
    if (!dragged) svg.setPointerCapture?.(e.pointerId);
    dragged = true;
    svg.classList.add("qm-panning");
    set({ k: drag.v.k, x: drag.v.x + dx, y: drag.v.y + dy });
  });
  const end = () => {
    drag = null;
    svg.classList.remove("qm-panning");
  };
  svg.addEventListener("pointerup", end);
  svg.addEventListener("pointercancel", end);

  svg.addEventListener(
    "click",
    (e) => {
      if (dragged) {
        e.stopPropagation();
        e.preventDefault();
        dragged = false;
        return;
      }
      const nodeEl = e.target.closest?.("g.qm-node");
      if (nodeEl && svg.contains(nodeEl)) {
        selectNode(nodeEl);
        return;
      }
      const edgeEl = e.target.closest?.("g.qm-edge");
      if (edgeEl && svg.contains(edgeEl)) {
        selectEdge(edgeEl);
        return;
      }
      if (e.target.closest?.("g.qm-bar, g.qm-mini")) return;
      clearSelection();
    },
    true
  );

  if (typeof document !== "undefined") {
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && inspector && !inspector.hidden) {
        clearSelection();
      }
    });
  }

  svg.addEventListener(
    "wheel",
    (e) => {
      if (!e.ctrlKey && !e.metaKey) return;
      e.preventDefault();
      const p = toPanel(e);
      set(zoomAt(v, Math.exp(-e.deltaY / 300), p.x, p.y, minK));
    },
    { passive: false }
  );
  svg.classList.add("qm-zoomable");
  set(v);
}

function scan(root) {
  if (root.querySelectorAll) root.querySelectorAll("g[data-qm-mesh]").forEach(wire);
}

if (typeof document !== "undefined") {
  scan(document);
  new MutationObserver((records) => {
    for (const r of records) for (const n of r.addedNodes) if (n.nodeType === 1) scan(n.parentNode || n);
  }).observe(document.documentElement, { childList: true, subtree: true });
}
