// quack-mesh topology plugin: pan, zoom, and minimap for anofox_plot_mesh
// drawings. The plugin wraps each topology inside
// <g data-qm-mesh data-qm-w="..." data-qm-h="...">; this script finds those
// groups (including panels added dynamically) and wires drag-to-pan,
// Ctrl/Cmd + wheel zoom, corner zoom/fit buttons, and minimap navigation.
// Far out, secondary micro-labels (.qm-s) hide via mesh-zoom.css.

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
      }
    },
    true
  );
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
