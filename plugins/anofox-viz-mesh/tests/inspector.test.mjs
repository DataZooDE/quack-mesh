import assert from "node:assert/strict";
import test from "node:test";
import { escHtml, formatNodeInspector, formatEdgeInspector } from "../assets/mesh-zoom.js";

test("escHtml escapes special characters", () => {
  assert.equal(escHtml(`<script>"a"&'b'</script>`), "&lt;script&gt;&quot;a&quot;&amp;&#39;b&#39;&lt;/script&gt;");
});

test("formatNodeInspector renders Node Details and Available Data sections", () => {
  const html = formatNodeInspector({
    id: "hub",
    title: "hub",
    zone: "Host 127.0.0.1",
    status: "ok",
    source: "self",
    endpoint: "quack:127.0.0.1:19501",
    rtt_ms: 0,
    hops: 0,
    fingerprint: "abcdef1234567890",
    auth_mode: "quack_oauth",
    tls: true,
    writes_allowed: false,
    available_data: [
      { schema: "sap", table: "mara", columns: ["matnr", "maktx"] },
      { schema: "mes", table: "orders", columns: ["order_id", "qty"], row_count: 50000 },
    ],
  });
  assert.match(html, /1\. Node Details/);
  assert.match(html, /2\. Available Data on Node \(2\)/);
  assert.match(html, /quack:127\.0\.0\.1:19501/);
  assert.match(html, /abcdef1234567890/);
  assert.match(html, /quack_oauth/);
  assert.match(html, /Enabled/);
  assert.match(html, /Read-only/);
  assert.match(html, /sap\.mara/);
  assert.match(html, /matnr, maktx/);
  assert.match(html, /mes\.orders/);
  assert.match(html, /50000 rows/);
});

test("formatNodeInspector shows clear empty state when no tables are exposed", () => {
  const html = formatNodeInspector({ id: "edge-1", status: "warn", available_data: [] });
  assert.match(html, /No local user tables exposed/);
});

test("formatEdgeInspector renders Network, Tunnel, and AuthN/AuthZ sections", () => {
  const html = formatEdgeInspector({
    source: "hub",
    target: "plant-17",
    style: "dashed",
    status: "ok",
    endpoint: "quack:127.0.0.1:41234",
    rtt_ms: 12.4,
    mbps: 100.0,
    discovery: "tunnel",
    tunnel_name: "ts_prod",
    tunnel_backend: "tailscale",
    tunnel_remote_uri: "quack:100.64.0.17:19494",
    transport_security: "Tailscale WireGuard",
    authentication: "quack-oauth JWT + Ed25519",
    authorization: "quack-oauth SQL AuthZ",
  });
  assert.match(html, /1\. Network Connection/);
  assert.match(html, /2\. Tunnel/);
  assert.match(html, /3\. Authentication &amp; Authorization/);
  assert.match(html, /12\.4 ms/);
  assert.match(html, /100\.0 Mbps/);
  assert.match(html, /Tailscale WireGuard/);
  assert.match(html, /ts_prod/);
  assert.match(html, /quack:100\.64\.0\.17:19494/);
  assert.match(html, /quack-oauth JWT \+ Ed25519/);
  assert.match(html, /quack-oauth SQL AuthZ/);
});

test("formatNodeInspector and formatEdgeInspector escape XSS payloads", () => {
  const nhtml = formatNodeInspector({
    id: "<b>bad</b>",
    available_data: [{ schema: "s", table: "<img src=x onerror=alert(1)>", columns: ["<c>"] }],
  });
  assert.doesNotMatch(nhtml, /<img /);
  assert.match(nhtml, /&lt;img src=x onerror=alert\(1\)&gt;/);
  const ehtml = formatEdgeInspector({ source: "a", target: "b", authentication: "<script>evil()</script>" });
  assert.doesNotMatch(ehtml, /<script>/);
  assert.match(ehtml, /&lt;script&gt;evil\(\)&lt;\/script&gt;/);
});
