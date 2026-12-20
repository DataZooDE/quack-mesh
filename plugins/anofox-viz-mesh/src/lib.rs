//! DataZoo-styled topology plugin for `quack-mesh` in `anofox-visualization`.
//!
//! Registers role `::MESH_TOPOLOGY` and contract macro
//! `anofox_plot_mesh(nodes, edges := NULL, focus := getvariable('selected'), hops := 2, width := 1200, height := 520)`.

use anofox_viz_plugin::{
    escape, export_plugin, serde_json, ContractInput, ContractMacro, ContractOption,
    ContractOutput, Manifest, Plugin, RenderInput, Role, Theme,
};
use serde_json::{Map, Value as Json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Debug, Clone, Default)]
pub struct MeshNode {
    pub id: String,
    pub title: String,
    pub mainstat: String,
    pub status: String,
    pub group: String,
    pub lane: String,
    pub story: String,
    pub rtt_ms: Option<f64>,
    pub hops: Option<i64>,
    pub source: String,
    pub endpoint: String,
    pub fingerprint: String,
    pub auth_mode: String,
    pub tls: Option<bool>,
    pub writes_allowed: Option<bool>,
    pub available_data: Vec<Json>,
}

#[derive(Debug, Clone, Default)]
pub struct MeshEdge {
    pub source: String,
    pub target: String,
    pub value: f64,
    pub label: String,
    pub style: String,
    pub status: String,
    pub tip: String,
    pub endpoint: String,
    pub rtt_ms: Option<f64>,
    pub mbps: Option<f64>,
    pub discovery: String,
    pub tunnel_name: String,
    pub tunnel_backend: String,
    pub tunnel_remote_uri: String,
    pub transport_security: String,
    pub authentication: String,
    pub authorization: String,
}

fn parse_available_data(val: Option<&Json>) -> Vec<Json> {
    let Some(v) = val else {
        return Vec::new();
    };
    match v {
        Json::Array(a) => a.clone(),
        Json::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else {
                serde_json::from_str::<Vec<Json>>(trimmed).unwrap_or_default()
            }
        }
        _ => Vec::new(),
    }
}

fn value_to_bool(v: &Json) -> Option<bool> {
    match v {
        Json::Bool(b) => Some(*b),
        Json::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

pub struct QuackMeshPlugin;

impl Plugin for QuackMeshPlugin {
    const MANIFEST: Manifest = Manifest {
        name: "quack-mesh",
        roles: &[Role {
            token: "MESH_TOPOLOGY",
            aliases: &[],
            summary: "quack-mesh P2P topology nodes grouped by network/host zone",
        }],
    };

    const MACROS: &'static [ContractMacro] = &[ContractMacro {
        plot: "mesh",
        named: &[
            ("edges", "NULL"),
            ("focus", "NULL"),
            ("hops", "2"),
            ("width", "1200"),
            ("height", "520"),
        ],
        options: &[
            ContractOption {
                key: "edges",
                param: "edges",
                fallback_var: None,
            },
            ContractOption {
                key: "focus",
                param: "focus",
                fallback_var: Some("selected"),
            },
            ContractOption {
                key: "hops",
                param: "hops",
                fallback_var: None,
            },
        ],
        description: "DataZoo-styled quack-mesh network topology from mesh_topology_nodes() \
with optional edges := (SELECT list({'source': source, 'target': target, 'value': value, \
'label': label, 'style': style, 'status': status, 'tip': tip}) FROM mesh_topology_edges(true)), \
focus := node id (defaults to getvariable('selected')) and hops := neighbourhood radius.",
        example: "SELECT anofox_plot_mesh(n, edges := (SELECT list(e) FROM mesh_topology_edges(true) e)) \
FROM mesh_topology_nodes() n",
    }];

    const ASSETS: &'static [(&'static str, &'static [u8])] = &[
        ("mesh-zoom.js", include_bytes!("../assets/mesh-zoom.js")),
        ("mesh-zoom.css", include_bytes!("../assets/mesh-zoom.css")),
    ];

    fn render(input: &RenderInput) -> Result<String, String> {
        let (nodes, edges) = parse_render_input(input);
        render_mesh_svg(&nodes, &edges, None, 2, input.width, input.height, &input.theme)
    }

    fn render_contract(input: &ContractInput) -> Result<ContractOutput, String> {
        let nodes = parse_nodes(&input.rows);
        let edges = parse_edges_option(input.options.get("edges"));
        let focus = input
            .options
            .get("focus")
            .and_then(Json::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let hops = input
            .options
            .get("hops")
            .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
            .unwrap_or(2)
            .max(0) as usize;
        let svg = render_mesh_svg(
            &nodes,
            &edges,
            focus,
            hops,
            input.width,
            input.height,
            &input.theme,
        )?;
        Ok(ContractOutput::Svg(svg))
    }
}

export_plugin!(QuackMeshPlugin);

fn parse_render_input(input: &RenderInput) -> (Vec<MeshNode>, Vec<MeshEdge>) {
    let id_col = input
        .role("MESH_TOPOLOGY")
        .or_else(|| input.columns.iter().find(|c| c.name.eq_ignore_ascii_case("id")));
    let Some(id_col) = id_col else {
        return (Vec::new(), Vec::new());
    };
    let n = id_col.values.len();
    let find = |names: &[&str]| {
        input
            .columns
            .iter()
            .find(|c| names.iter().any(|nm| c.name.eq_ignore_ascii_case(nm)))
    };
    let title_c = find(&["title", "label", "name"]);
    let main_c = find(&["mainstat", "metric"]);
    let status_c = find(&["status", "state"]);
    let group_c = find(&["group", "category", "source"]);
    let lane_c = find(&["lane", "role"]);
    let story_c = find(&["story", "description"]);
    let rtt_c = find(&["rtt_ms", "rtt"]);
    let hops_c = find(&["hops"]);
    let src_c = find(&["source", "transport"]);
    let ep_c = find(&["endpoint", "listen", "advertise", "uri", "addr"]);
    let fp_c = find(&["fingerprint", "fp"]);
    let auth_c = find(&["auth_mode", "auth"]);
    let tls_c = find(&["tls"]);
    let writes_c = find(&["writes_allowed"]);
    let data_c = find(&["available_data"]);
    let mut nodes = Vec::with_capacity(n);
    for i in 0..n {
        let Some(id) = id_col.values.get(i).and_then(Json::as_str) else {
            continue;
        };
        let get_s = |c: Option<&anofox_viz_plugin::Column>| {
            c.and_then(|col| col.values.get(i))
                .and_then(value_to_string)
                .unwrap_or_default()
        };
        let story = get_s(src_c);
        let story_val = get_s(story_c);
        let raw_ep = get_s(ep_c);
        let endpoint = if !raw_ep.is_empty() {
            raw_ep
        } else {
            extract_endpoint_from_text(&story_val).unwrap_or_default()
        };
        nodes.push(MeshNode {
            id: id.to_string(),
            title: {
                let t = get_s(title_c);
                if t.is_empty() { id.to_string() } else { t }
            },
            mainstat: get_s(main_c),
            status: {
                let s = get_s(status_c);
                if s.is_empty() { "ok".to_string() } else { s }
            },
            group: {
                let g = get_s(group_c);
                if g.is_empty() { "paired".to_string() } else { g }
            },
            lane: {
                let l = get_s(lane_c);
                if l.is_empty() { "Mesh Peers".to_string() } else { l }
            },
            story: story_val,
            rtt_ms: rtt_c.and_then(|c| c.f64(i)),
            hops: hops_c.and_then(|c| c.values.get(i)).and_then(Json::as_i64),
            source: story,
            endpoint,
            fingerprint: get_s(fp_c),
            auth_mode: get_s(auth_c),
            tls: tls_c.and_then(|c| c.values.get(i)).and_then(value_to_bool),
            writes_allowed: writes_c.and_then(|c| c.values.get(i)).and_then(value_to_bool),
            available_data: parse_available_data(data_c.and_then(|c| c.values.get(i))),
        });
    }
    let edges = input
        .columns
        .iter()
        .find(|c| c.role == "EDGES" || c.name.eq_ignore_ascii_case("edges"))
        .and_then(|c| c.values.first())
        .map(|v| parse_edges_option(Some(v)))
        .unwrap_or_default();
    (nodes, edges)
}

fn value_to_string(v: &Json) -> Option<String> {
    match v {
        Json::Null => None,
        Json::String(s) => Some(s.clone()),
        Json::Number(n) => Some(n.to_string()),
        Json::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn parse_nodes(rows: &[Map<String, Json>]) -> Vec<MeshNode> {
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let str_field = |keys: &[&str]| {
            keys.iter()
                .find_map(|k| r.get(*k).and_then(value_to_string))
                .unwrap_or_default()
        };
        let id = str_field(&["id", "node_id"]);
        if id.is_empty() {
            continue;
        }
        let title = str_field(&["title", "label", "name"]);
        let group = str_field(&["group", "category"]);
        let source = str_field(&["source", "transport"]);
        let status = str_field(&["status", "state"]);
        let lane = str_field(&["lane", "role"]);
        let rtt_ms = r
            .get("rtt_ms")
            .or_else(|| r.get("rtt"))
            .and_then(Json::as_f64);
        let hops = r
            .get("hops")
            .and_then(|v| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)));
        let story = str_field(&["story", "description"]);
        let raw_ep = str_field(&["endpoint", "listen", "advertise", "uri", "addr"]);
        let endpoint = if !raw_ep.is_empty() {
            raw_ep
        } else {
            extract_endpoint_from_text(&story)
                .or_else(|| extract_endpoint_from_text(&title))
                .unwrap_or_default()
        };
        out.push(MeshNode {
            id: id.clone(),
            title: if title.is_empty() { id } else { title },
            mainstat: str_field(&["mainstat", "metric"]),
            status: if status.is_empty() {
                "ok".to_string()
            } else {
                status
            },
            group: if group.is_empty() {
                if source.is_empty() {
                    "paired".to_string()
                } else {
                    source.clone()
                }
            } else {
                group.clone()
            },
            lane: if lane.is_empty() {
                "Mesh Peers".to_string()
            } else {
                lane
            },
            story,
            rtt_ms,
            hops,
            source: if source.is_empty() {
                group
            } else {
                source
            },
            endpoint,
            fingerprint: str_field(&["fingerprint", "fp"]),
            auth_mode: str_field(&["auth_mode", "auth"]),
            tls: r.get("tls").and_then(value_to_bool),
            writes_allowed: r.get("writes_allowed").and_then(value_to_bool),
            available_data: parse_available_data(r.get("available_data")),
        });
    }
    out
}

fn parse_edges_option(opt: Option<&Json>) -> Vec<MeshEdge> {
    let Some(val) = opt else {
        return Vec::new();
    };
    let arr = match val {
        Json::Array(a) => a.clone(),
        Json::String(s) => serde_json::from_str::<Vec<Json>>(s).unwrap_or_default(),
        _ => return Vec::new(),
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let get_s = |keys: &[&str]| {
            keys.iter()
                .find_map(|k| obj.get(*k).and_then(value_to_string))
                .unwrap_or_default()
        };
        let source = get_s(&["source", "from", "src"]);
        let target = get_s(&["target", "to", "dst"]);
        if source.is_empty() || target.is_empty() {
            continue;
        }
        let value = obj
            .get("value")
            .or_else(|| obj.get("bytes"))
            .and_then(Json::as_f64)
            .unwrap_or(1.0)
            .max(0.0);
        let style = get_s(&["style"]);
        let status = get_s(&["status"]);
        out.push(MeshEdge {
            source,
            target,
            value,
            label: get_s(&["label"]),
            style: if style.is_empty() {
                "solid".to_string()
            } else {
                style
            },
            status: if status.is_empty() {
                "ok".to_string()
            } else {
                status
            },
            tip: get_s(&["tip"]),
            endpoint: get_s(&["endpoint", "uri"]),
            rtt_ms: obj.get("rtt_ms").and_then(Json::as_f64),
            mbps: obj.get("mbps").and_then(Json::as_f64),
            discovery: get_s(&["discovery"]),
            tunnel_name: get_s(&["tunnel_name", "via_tunnel"]),
            tunnel_backend: get_s(&["tunnel_backend"]),
            tunnel_remote_uri: get_s(&["tunnel_remote_uri", "remote_uri"]),
            transport_security: get_s(&["transport_security"]),
            authentication: get_s(&["authentication"]),
            authorization: get_s(&["authorization"]),
        });
    }
    out
}

struct Palette {
    bg: String,
    bg_border: String,
    dot: String,
    lane_bg: String,
    lane_bg_opacity: &'static str,
    lane_border: String,
    lane_border_opacity: &'static str,
    lane_title_bg: String,
    lane_title_opacity: &'static str,
    card: String,
    card_border: String,
    shadow: String,
    shadow_opacity: &'static str,
    ink: String,
    muted: String,
    edge_solid: &'static str,
    edge_label_bg: String,
    legend_bg: String,
    legend_bg_opacity: &'static str,
    pending_fill: &'static str,
    pending_ink: &'static str,
    coord_fill: &'static str,
    coord_ink: &'static str,
    flow: &'static str,
    bad: &'static str,
    warn: &'static str,
    pending: &'static str,
    ok: &'static str,
}

impl Palette {
    fn from_theme(theme: &Theme) -> Self {
        if theme.dark {
            // anofox-visualization's dark-mode neutral remapper inverts any low-chroma
            // hex color (`max(r,g,b)-min(r,g,b) <= 32`) not owned by `theme`.
            // Use `theme.card`/`theme.ink`/`theme.muted` for neutral surfaces and
            // deep espresso `#2E1E00` (chroma 46) for text on `#FDD835` yellow so
            // dark mode renders with crisp contrast both in `dashboard --dark` and standalone.
            let card = if theme.card.is_empty() { "#16181D".into() } else { theme.card.clone() };
            let ink = if theme.ink.is_empty() { "#F3F4F6".into() } else { theme.ink.clone() };
            let muted = if theme.muted.is_empty() { "#9CA3AF".into() } else { theme.muted.clone() };
            Self {
                bg: card.clone(),
                bg_border: muted.clone(),
                dot: muted.clone(),
                lane_bg: ink.clone(),
                lane_bg_opacity: "0.05",
                lane_border: muted.clone(),
                lane_border_opacity: "0.35",
                lane_title_bg: ink.clone(),
                lane_title_opacity: "0.10",
                card: card.clone(),
                card_border: ink.clone(),
                shadow: card.clone(),
                shadow_opacity: "0.0",
                ink,
                muted,
                edge_solid: "#94A3B8",
                edge_label_bg: card.clone(),
                legend_bg: card,
                legend_bg_opacity: "0.95",
                pending_fill: "#452A04",
                pending_ink: "#FDE68A",
                coord_fill: "#FDD835",
                coord_ink: "#2E1E00",
                flow: "#E65100",
                bad: "#C62828",
                warn: "#D97706",
                pending: "#F59E0B",
                ok: "#10B981",
            }
        } else {
            Self {
                bg: "#FFF8E1".into(),
                bg_border: "#E0D4B0".into(),
                dot: "#E5D9B6".into(),
                lane_bg: "#FFF3CC".into(),
                lane_bg_opacity: "1",
                lane_border: "#E5D7AE".into(),
                lane_border_opacity: "1",
                lane_title_bg: "#EFE2B8".into(),
                lane_title_opacity: "1",
                card: "#FFFDF5".into(),
                card_border: "#1A1A1A".into(),
                shadow: "#1A1A1A".into(),
                shadow_opacity: "0.10",
                ink: if theme.ink.is_empty() { "#1A1A1A".into() } else { theme.ink.clone() },
                muted: if theme.muted.is_empty() { "#5C5546".into() } else { theme.muted.clone() },
                edge_solid: "#475569",
                edge_label_bg: "#FFFDF5".into(),
                legend_bg: "#FFF3CC".into(),
                legend_bg_opacity: "1",
                pending_fill: "#FEF3C7",
                pending_ink: "#92400E",
                coord_fill: "#FDD835",
                coord_ink: "#1A1A1A",
                flow: "#E65100",
                bad: "#C62828",
                warn: "#D97706",
                pending: "#F59E0B",
                ok: "#00897B",
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Pos {
    x: f64,
    y: f64,
    zone_idx: usize,
    row_idx: usize,
    col_idx: usize,
}

/// Extract a `host:port` token (e.g. `127.0.0.1:19501` or `node.local:19494`) from free text.
fn extract_endpoint_from_text(text: &str) -> Option<String> {
    for raw in text.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '|' | '(' | ')' | '[' | ']' | '<' | '>')) {
        let tok = raw.trim_matches(|c: char| matches!(c, '\'' | '"' | '.'));
        let tok = tok
            .strip_prefix("quacks://")
            .or_else(|| tok.strip_prefix("quack://"))
            .or_else(|| tok.strip_prefix("quacks:"))
            .or_else(|| tok.strip_prefix("quack:"))
            .or_else(|| tok.strip_prefix("tcp://"))
            .unwrap_or(tok);
        if let Some((host, port_s)) = tok.rsplit_once(':') {
            if !host.is_empty()
                && !port_s.is_empty()
                && port_s.len() <= 5
                && port_s.chars().all(|c| c.is_ascii_digit())
                && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            {
                if let Ok(port) = port_s.parse::<u16>() {
                    if port > 0 {
                        return Some(format!("{host}:{port}"));
                    }
                }
            }
        }
    }
    None
}

/// Return a compact `:port` suffix when `endpoint` (or fallback text) carries a TCP port.
fn short_port_tag(endpoint: &str, story: &str, title: &str) -> Option<String> {
    let ep = if !endpoint.trim().is_empty() {
        extract_endpoint_from_text(endpoint).unwrap_or_else(|| endpoint.trim().to_string())
    } else {
        extract_endpoint_from_text(story).or_else(|| extract_endpoint_from_text(title))?
    };
    let (_, port_s) = ep.rsplit_once(':')?;
    if !port_s.is_empty() && port_s.chars().all(|c| c.is_ascii_digit()) {
        Some(format!(":{port_s}"))
    } else {
        None
    }
}

fn zone_rank(lane: &str) -> (usize, String) {
    let trimmed = lane.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "" => (0, "Mesh Peers".into()),
        "pending" | "discovered" | "inbox" => (2, "Pending".into()),
        "revoked" => (3, "Revoked".into()),
        _ => (0, trimmed.to_string()),
    }
}

fn is_self_node(n: &MeshNode) -> bool {
    n.source.trim().eq_ignore_ascii_case("self")
        || n.group.trim().eq_ignore_ascii_case("self")
}

fn is_revoked_zone(lane: &str) -> bool {
    lane.trim().eq_ignore_ascii_case("revoked")
}

fn normalize_status(s: &str) -> &'static str {
    match s.trim().to_ascii_lowercase().as_str() {
        "bad" | "revoked" | "down" | "error" | "offline" | "denied" | "critical" => "bad",
        "warn" | "warning" | "degraded" | "pending" | "stale" | "slow" => "warn",
        _ => "ok",
    }
}

fn is_pending_node(n: &MeshNode) -> bool {
    let lane = n.lane.trim().to_ascii_lowercase();
    let group = n.group.trim().to_ascii_lowercase();
    let main = n.mainstat.trim().to_ascii_lowercase();
    lane == "pending" || group == "pending" || main == "pending"
}

fn transport_badge(source: &str, group: &str) -> (&'static str, &'static str, &'static str) {
    let key = if !source.trim().is_empty() {
        source.trim().to_ascii_lowercase()
    } else {
        group.trim().to_ascii_lowercase()
    };
    match key.as_str() {
        "self" | "local" | "coordinator" => ("SELF", "#2E1E00", "#FDD835"),
        "paired" | "pair" | "tofu" => ("PAIR", "#00897B", "#FFFFFF"),
        "dns" | "dnstxt" | "dns-txt" => ("DNS", "#1565C0", "#FFFFFF"),
        "srv" | "dns-srv" => ("SRV", "#283593", "#FFFFFF"),
        "tunnel" | "wireguard" | "wg" | "tailscale" | "headscale" => ("WG", "#6A1B9A", "#FFFFFF"),
        "ssh" | "bastion" => ("SSH", "#455A64", "#FFFFFF"),
        "mdns" | "bonjour" | "zeroconf" => ("mDNS", "#D97706", "#FFFFFF"),
        "pending" => ("PEND", "#F59E0B", "#2E1E00"),
        _ => ("LINK", "#64748B", "#FFFFFF"),
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('\u{2026}');
    out
}

fn filter_by_focus(
    nodes: &[MeshNode],
    edges: &[MeshEdge],
    focus: Option<&str>,
    hops: usize,
) -> (Vec<MeshNode>, Vec<MeshEdge>, Option<String>, bool) {
    let Some(focus_id) = focus.map(str::trim).filter(|s| !s.is_empty()) else {
        return (nodes.to_vec(), edges.to_vec(), None, false);
    };
    if !nodes.iter().any(|n| n.id == focus_id) {
        return (nodes.to_vec(), edges.to_vec(), Some(focus_id.to_string()), true);
    }
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for e in edges {
        adj.entry(e.source.as_str()).or_default().push(e.target.as_str());
        adj.entry(e.target.as_str()).or_default().push(e.source.as_str());
    }
    let mut keep: BTreeSet<&str> = BTreeSet::new();
    let mut q: VecDeque<(&str, usize)> = VecDeque::new();
    keep.insert(focus_id);
    q.push_back((focus_id, 0));
    while let Some((cur, d)) = q.pop_front() {
        if d >= hops {
            continue;
        }
        if let Some(nbrs) = adj.get(cur) {
            for &nx in nbrs {
                if keep.insert(nx) {
                    q.push_back((nx, d + 1));
                }
            }
        }
    }
    let kept_nodes: Vec<MeshNode> = nodes
        .iter()
        .filter(|n| keep.contains(n.id.as_str()))
        .cloned()
        .collect();
    let kept_edges: Vec<MeshEdge> = edges
        .iter()
        .filter(|e| keep.contains(e.source.as_str()) && keep.contains(e.target.as_str()))
        .cloned()
        .collect();
    (kept_nodes, kept_edges, Some(focus_id.to_string()), false)
}

fn node_icon(pending: bool, revoked: bool, x: f64, y: f64, fg: &str) -> String {
    if pending {
        format!(
            "<path d=\"M{:.1} {:.1} H{:.1} L{:.1} {:.1} L{:.1} {:.1} H{:.1} L{:.1} {:.1} Z\" fill=\"none\" stroke=\"{fg}\" stroke-width=\"1.6\" stroke-linejoin=\"round\"/>\
             <circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"1.3\" fill=\"{fg}\"/>",
            x + 6.5, y + 5.0, x + 15.5,
            x + 11.0, y + 11.0,
            x + 15.5, y + 17.0, x + 6.5,
            x + 11.0, y + 11.0,
            x + 11.0, y + 14.8,
        )
    } else if revoked {
        format!(
            "<circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"6.2\" fill=\"none\" stroke=\"{fg}\" stroke-width=\"1.7\"/>\
             <line x1=\"{:.1}\" y1=\"{:.1}\" x2=\"{:.1}\" y2=\"{:.1}\" stroke=\"{fg}\" stroke-width=\"1.8\" stroke-linecap=\"round\"/>",
            x + 11.0, y + 11.0,
            x + 6.8, y + 15.2, x + 15.2, y + 6.8,
        )
    } else {
        // Uniform peer cylinder icon for all active equal P2P nodes
        format!(
            "<ellipse cx=\"{:.1}\" cy=\"{:.1}\" rx=\"6.2\" ry=\"2.4\" fill=\"none\" stroke=\"{fg}\" stroke-width=\"1.6\"/>\
             <path d=\"M{:.1} {:.1} V{:.1} C{:.1} {:.1} {:.1} {:.1} {:.1} {:.1} V{:.1}\" fill=\"none\" stroke=\"{fg}\" stroke-width=\"1.6\"/>\
             <path d=\"M{:.1} {:.1} C{:.1} {:.1} {:.1} {:.1} {:.1} {:.1}\" fill=\"none\" stroke=\"{fg}\" stroke-width=\"1.4\"/>",
            x + 11.0, y + 6.5,
            x + 4.8, y + 6.5, y + 15.5, x + 4.8, y + 17.9, x + 17.2, y + 17.9, x + 17.2, y + 15.5, y + 6.5,
            x + 4.8, y + 11.0, x + 4.8, y + 13.4, x + 17.2, y + 13.4, x + 17.2, y + 11.0,
        )
    }
}

fn format_summary(nodes: &[MeshNode], edges: &[MeshEdge]) -> String {
    let flow = edges.iter().filter(|e| e.style.eq_ignore_ascii_case("flow")).count();
    let pending = nodes.iter().filter(|n| is_pending_node(n)).count();
    let bad = nodes.iter().filter(|n| normalize_status(&n.status) == "bad").count();
    let mut parts = vec![
        format!("{} node{}", nodes.len(), if nodes.len() == 1 { "" } else { "s" }),
        format!("{} link{}", edges.len(), if edges.len() == 1 { "" } else { "s" }),
    ];
    if flow > 0 {
        parts.push(format!("{flow} flow"));
    }
    if pending > 0 {
        parts.push(format!("{pending} pending"));
    }
    if bad > 0 {
        parts.push(format!("{bad} revoked/down"));
    }
    parts.join(" \u{00b7} ")
}

fn draw_defs(p: &Palette) -> String {
    format!(
        "<defs>\
<pattern id=\"qm-dots\" width=\"24\" height=\"24\" patternUnits=\"userSpaceOnUse\">\
<circle cx=\"2\" cy=\"2\" r=\"1\" fill=\"{dot}\" opacity=\"0.45\"/>\
</pattern>\
<marker id=\"qm-dot-solid\" viewBox=\"0 0 8 8\" refX=\"4\" refY=\"4\" markerWidth=\"6\" markerHeight=\"6\" markerUnits=\"userSpaceOnUse\">\
<circle cx=\"4\" cy=\"4\" r=\"2.8\" fill=\"{solid}\"/>\
</marker>\
<marker id=\"qm-dot-dashed\" viewBox=\"0 0 8 8\" refX=\"4\" refY=\"4\" markerWidth=\"6\" markerHeight=\"6\" markerUnits=\"userSpaceOnUse\">\
<circle cx=\"4\" cy=\"4\" r=\"2.8\" fill=\"{pending}\"/>\
</marker>\
<marker id=\"qm-dot-bad\" viewBox=\"0 0 8 8\" refX=\"4\" refY=\"4\" markerWidth=\"6\" markerHeight=\"6\" markerUnits=\"userSpaceOnUse\">\
<circle cx=\"4\" cy=\"4\" r=\"2.8\" fill=\"{bad}\"/>\
</marker>\
<marker id=\"qm-arrow-flow\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"12\" markerHeight=\"12\" markerUnits=\"userSpaceOnUse\" orient=\"auto-start-reverse\">\
<path d=\"M0 1 L9.5 5 L0 9 Z\" fill=\"{flow}\"/>\
</marker>\
</defs>",
        dot = p.dot,
        solid = p.edge_solid,
        flow = p.flow,
        pending = p.pending,
        bad = p.bad,
    )
}

fn draw_header(
    out: &mut String,
    p: &Palette,
    width: f64,
    summary: &str,
    focus_note: Option<&str>,
) {
    let narrow = width < 760.0;
    let title = if narrow { "quack-mesh" } else { "quack-mesh Topology" };
    let title_fs = if narrow { "13.5" } else { "15" };
    let sum_fs = if narrow { "9.8" } else { "11" };
    let max_sum_chars = if narrow { 64 } else { 88 };
    let sum_txt = if narrow {
        truncate(
            &summary
                .replace("pending", "pend")
                .replace("revoked/down", "rev/down"),
            max_sum_chars,
        )
    } else {
        truncate(summary, max_sum_chars)
    };
    out.push_str(&format!(
        "<rect x=\"18\" y=\"14\" width=\"8\" height=\"22\" rx=\"3\" fill=\"{}\"/>\
<text x=\"34\" y=\"29.5\" font-family=\"system-ui,-apple-system,Segoe UI,Roboto,sans-serif\" font-size=\"{title_fs}\" font-weight=\"700\" fill=\"{}\">{title}</text>\
<text x=\"{:.1}\" y=\"29\" text-anchor=\"end\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"{sum_fs}\" fill=\"{}\">{}</text>",
        p.coord_fill,
        p.ink,
        width - 18.0,
        p.muted,
        escape(&sum_txt),
    ));
    if let Some(note) = focus_note {
        let chip_x = if narrow { 132.0 } else { 212.0 };
        let nw = (note.chars().count() as f64 * 6.4 + 16.0).min((width - chip_x - 200.0).max(96.0));
        out.push_str(&format!(
            "<rect x=\"{chip_x:.1}\" y=\"14\" width=\"{nw:.1}\" height=\"21\" rx=\"10\" fill=\"{bg}\" stroke=\"{st}\" stroke-width=\"1.2\"/>\
<text x=\"{:.1}\" y=\"28\" text-anchor=\"middle\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"10\" font-weight=\"600\" fill=\"{fg}\">{}</text>",
            chip_x + nw / 2.0,
            escape(&truncate(note, 34)),
            bg = p.coord_fill,
            st = p.coord_ink,
            fg = p.coord_ink,
        ));
    }
}

fn draw_legend(out: &mut String, p: &Palette, width: f64, height: f64) {
    let ly = height - 36.0;
    let narrow = width < 760.0;
    out.push_str(&format!(
        "<rect x=\"16\" y=\"{ly:.1}\" width=\"{:.1}\" height=\"26\" rx=\"7\" fill=\"{}\" fill-opacity=\"{}\" stroke=\"{}\" stroke-opacity=\"{}\" stroke-width=\"1\"/>",
        width - 32.0,
        p.legend_bg,
        p.legend_bg_opacity,
        p.lane_border,
        p.lane_border_opacity,
    ));
    let items: [(&str, &str, &str, &str); 6] = [
        ("rect", p.coord_fill, "This Node (local session)", "This Node"),
        ("rect", p.card.as_str(), "Mesh Peer", "Peer"),
        ("dashrect", p.pending, "Pending", "Pending"),
        ("ring", p.bad, "Revoked / Down", "Revoked"),
        ("solidline", p.edge_solid, "P2P Link", "P2P Link"),
        ("flowline", p.flow, "Active Query Flow", "Flow"),
    ];
    let mut cx = if narrow { 24.0 } else { 28.0 };
    let mid_y = ly + 13.0;
    let fs = if narrow { "9.5" } else { "10.5" };
    let cw = if narrow { 5.6 } else { 6.3 };
    let gap = if narrow { 12.0 } else { 20.0 };
    for (kind, color, full_label, short_label) in items {
        let label = if narrow { short_label } else { full_label };
        if cx > width - 38.0 {
            break;
        }
        match kind {
            "rect" => {
                out.push_str(&format!(
                    "<rect x=\"{cx:.1}\" y=\"{:.1}\" width=\"11\" height=\"11\" rx=\"2.5\" fill=\"{color}\" stroke=\"{}\" stroke-width=\"1.2\"/>",
                    mid_y - 5.5,
                    p.card_border,
                ));
                cx += 15.5;
            }
            "dashrect" => {
                out.push_str(&format!(
                    "<rect x=\"{cx:.1}\" y=\"{:.1}\" width=\"11\" height=\"11\" rx=\"2.5\" fill=\"{}\" stroke=\"{color}\" stroke-width=\"1.5\" stroke-dasharray=\"3,2\"/>",
                    mid_y - 5.5,
                    p.pending_fill,
                ));
                cx += 15.5;
            }
            "ring" => {
                out.push_str(&format!(
                    "<circle cx=\"{:.1}\" cy=\"{mid_y:.1}\" r=\"5\" fill=\"none\" stroke=\"{color}\" stroke-width=\"2.1\"/>",
                    cx + 5.5,
                ));
                cx += 15.5;
            }
            "solidline" => {
                out.push_str(&format!(
                    "<line x1=\"{cx:.1}\" y1=\"{mid_y:.1}\" x2=\"{:.1}\" y2=\"{mid_y:.1}\" stroke=\"{color}\" stroke-width=\"2\"/>",
                    cx + 14.0,
                ));
                cx += 19.0;
            }
            _ => {
                out.push_str(&format!(
                    "<line x1=\"{cx:.1}\" y1=\"{mid_y:.1}\" x2=\"{:.1}\" y2=\"{mid_y:.1}\" stroke=\"{color}\" stroke-width=\"3\" stroke-linecap=\"round\"/>",
                    cx + 14.0,
                ));
                cx += 19.0;
            }
        }
        out.push_str(&format!(
            "<text x=\"{cx:.1}\" y=\"{:.1}\" font-family=\"system-ui,-apple-system,Segoe UI,Roboto,sans-serif\" font-size=\"{fs}\" font-weight=\"500\" fill=\"{}\">{}</text>",
            mid_y + 3.4,
            p.ink,
            escape(label),
        ));
        cx += label.chars().count() as f64 * cw + gap;
    }
}

/// Render a DataZoo-styled quack-mesh topology SVG body (safe for `anofox-visualization` sandbox).
pub fn render_mesh_svg(
    nodes: &[MeshNode],
    edges: &[MeshEdge],
    focus: Option<&str>,
    hops: usize,
    width: u32,
    height: u32,
    theme: &Theme,
) -> Result<String, String> {
    let w = width.max(360) as f64;
    let h = height.max(240) as f64;
    let p = Palette::from_theme(theme);

    let mut out = String::with_capacity(4096 + nodes.len() * 1024 + edges.len() * 512);
    out.push_str(&draw_defs(&p));
    out.push_str(&format!(
        "<rect x=\"0.5\" y=\"0.5\" width=\"{:.1}\" height=\"{:.1}\" rx=\"10\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1\"/>",
        w - 1.0,
        h - 1.0,
        p.bg,
        p.bg_border,
    ));
    out.push_str(&format!(
        "<rect x=\"1\" y=\"1\" width=\"{:.1}\" height=\"{:.1}\" rx=\"10\" fill=\"url(#qm-dots)\" opacity=\"0.75\"/>",
        w - 2.0,
        h - 2.0,
    ));

    if nodes.is_empty() {
        draw_header(&mut out, &p, w, "0 nodes \u{00b7} 0 links", None);
        let cx = w / 2.0;
        let cy = h / 2.0;
        out.push_str(&format!(
            "<g data-qm-mesh=\"1\" data-qm-w=\"{w:.0}\" data-qm-h=\"{h:.0}\"><g>\
<rect x=\"{:.1}\" y=\"{:.1}\" width=\"320\" height=\"86\" rx=\"10\" fill=\"{}\" stroke=\"{}\" stroke-width=\"1.6\" stroke-dasharray=\"6,4\"/>\
<text x=\"{cx:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-family=\"system-ui,-apple-system,Segoe UI,Roboto,sans-serif\" font-size=\"14\" font-weight=\"700\" fill=\"{}\">No mesh nodes</text>\
<text x=\"{cx:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-family=\"system-ui,-apple-system,Segoe UI,Roboto,sans-serif\" font-size=\"11.5\" fill=\"{}\">Pass rows from mesh_topology_nodes() to render the mesh.</text>\
</g></g>",
            cx - 160.0,
            cy - 43.0,
            p.card,
            p.pending,
            cy - 6.0,
            p.ink,
            cy + 16.0,
            p.muted,
        ));
        draw_legend(&mut out, &p, w, h);
        return Ok(out);
    }

    let (view_nodes, view_edges, focus_id, focus_missed) = filter_by_focus(nodes, edges, focus, hops);
    let summary = format_summary(&view_nodes, &view_edges);
    let focus_note = focus_id.as_ref().map(|fid| {
        if focus_missed {
            format!("focus '{fid}' not found (showing all)")
        } else {
            format!("focus: {fid} (\u{00b1}{hops} hop{})", if hops == 1 { "" } else { "s" })
        }
    });
    draw_header(&mut out, &p, w, &summary, focus_note.as_deref());

    // Group equal peers into network/host zones (no hierarchy tiers)
    let mut zone_map: BTreeMap<(usize, String), Vec<&MeshNode>> = BTreeMap::new();
    for n in &view_nodes {
        let key = if is_pending_node(n) {
            (2, "Pending".into())
        } else if is_revoked_zone(&n.lane) {
            (3, "Revoked".into())
        } else {
            zone_rank(&n.lane)
        };
        zone_map.entry(key).or_default().push(n);
    }

    let zones: Vec<(String, Vec<&MeshNode>)> = zone_map
        .into_iter()
        .map(|((_, label), list)| (label, list))
        .collect();

    let dense = view_nodes.len() > 12;
    let node_w: f64 = if dense { 174.0 } else { 198.0 };
    let node_h: f64 = if dense { 66.0 } else { 82.0 };
    let zone_pad_x: f64 = if dense { 16.0 } else { 22.0 };
    let zone_top: f64 = if dense { 34.0 } else { 38.0 };
    let zone_pad_bottom: f64 = if dense { 16.0 } else { 20.0 };
    let node_gap_x: f64 = if dense { 18.0 } else { 24.0 };
    let node_gap_y: f64 = if dense { 16.0 } else { 24.0 };
    let zone_gap_x: f64 = if dense { 56.0 } else { 72.0 };
    let zone_gap_y: f64 = if dense { 48.0 } else { 62.0 };
    let declutter_edge_labels = view_edges.len() > 14;

    // Balanced 2D grid of zones (1x1, 2x1, 3x1, 2x2, 3x2, ceil(sqrt(n)))
    let nz = zones.len().max(1);
    let grid_cols = match nz {
        1 => 1,
        2 => 2,
        3 => if w >= 760.0 { 3 } else { 2 },
        4 => 2,
        5 | 6 => 3,
        _ => (nz as f64).sqrt().ceil() as usize,
    };
    let grid_rows = (nz + grid_cols - 1) / grid_cols;

    // Compute balanced multi-column card grid inside each zone
    let zone_dims: Vec<(usize, usize, f64, f64)> = zones
        .iter()
        .map(|(_, list)| {
            let count = list.len().max(1);
            let cols = if nz == 1 {
                match count {
                    1 => 1,
                    2 => 2,
                    3..=6 => 3.min(count),
                    7..=12 => 4,
                    13..=25 => 5,
                    _ => 6,
                }
            } else {
                match count {
                    1 => 1,
                    2 => if nz <= 2 { 2 } else { 1 },
                    3..=4 => 2,
                    5..=9 => 3,
                    10..=16 => 4,
                    _ => 5,
                }
            };
            let rows = (count + cols - 1) / cols;
            let zw = zone_pad_x * 2.0 + (cols as f64) * node_w + (cols.saturating_sub(1) as f64) * node_gap_x;
            let zh = zone_top + (rows as f64) * node_h + (rows.saturating_sub(1) as f64) * node_gap_y + zone_pad_bottom;
            (cols, rows, zw, zh)
        })
        .collect();

    // Compute per-column widths and per-row heights for clean 2D zone alignment
    let mut col_widths = vec![0.0_f64; grid_cols];
    let mut row_heights = vec![0.0_f64; grid_rows];
    for (zi, &(_, _, zw, zh)) in zone_dims.iter().enumerate() {
        let gc = zi % grid_cols;
        let gr = zi / grid_cols;
        col_widths[gc] = col_widths[gc].max(zw);
        row_heights[gr] = row_heights[gr].max(zh);
    }

    let mut col_xs = vec![0.0_f64; grid_cols];
    for c in 1..grid_cols {
        col_xs[c] = col_xs[c - 1] + col_widths[c - 1] + zone_gap_x;
    }
    let mut row_ys = vec![0.0_f64; grid_rows];
    for r in 1..grid_rows {
        row_ys[r] = row_ys[r - 1] + row_heights[r - 1] + zone_gap_y;
    }
    let total_w = col_widths.iter().sum::<f64>() + (grid_cols.saturating_sub(1) as f64) * zone_gap_x;
    let total_h = row_heights.iter().sum::<f64>() + (grid_rows.saturating_sub(1) as f64) * zone_gap_y;

    let mut positions: BTreeMap<&str, Pos> = BTreeMap::new();
    let mut node_zone_label: BTreeMap<&str, &str> = BTreeMap::new();

    let mut inner = String::with_capacity(4096 + view_nodes.len() * 640);

    // Draw zone boxes first
    for (zi, (zone_label, list)) in zones.iter().enumerate() {
        let gc = zi % grid_cols;
        let gr = zi / grid_cols;
        let (cols, rows, zw, zh) = zone_dims[zi];
        let cell_w = col_widths[gc];
        let cell_h = row_heights[gr];
        let zx = col_xs[gc];
        let zy = row_ys[gr];
        let box_w = cell_w.max(zw);
        let box_h = cell_h.max(zh);

        let is_pending_zone = zone_label == "Pending";
        let is_revoked_z = is_revoked_zone(zone_label);
        let dash = if is_pending_zone { " stroke-dasharray=\"5,4\"" } else { "" };
        let zstroke = if is_pending_zone {
            p.pending
        } else if is_revoked_z {
            p.bad
        } else {
            &p.lane_border
        };
        let title_bg = if is_pending_zone {
            p.pending_fill
        } else {
            p.lane_title_bg.as_str()
        };
        let title_fg = if is_pending_zone {
            p.pending_ink
        } else if is_revoked_z {
            p.bad
        } else {
            &p.muted
        };
        inner.push_str(&format!(
            "<rect data-zone=\"{}\" x=\"{zx:.1}\" y=\"{zy:.1}\" width=\"{box_w:.1}\" height=\"{box_h:.1}\" rx=\"12\" fill=\"{}\" fill-opacity=\"{}\" stroke=\"{zstroke}\" stroke-opacity=\"{}\" stroke-width=\"1.2\"{dash}/>\
<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"19\" rx=\"9.5\" fill=\"{title_bg}\" fill-opacity=\"{}\"/>\
<text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-family=\"system-ui,-apple-system,Segoe UI,Roboto,sans-serif\" font-size=\"10.2\" font-weight=\"700\" letter-spacing=\"0.35\" fill=\"{title_fg}\">{} ({})</text>",
            escape(zone_label),
            p.lane_bg,
            p.lane_bg_opacity,
            if is_pending_zone || is_revoked_z { "0.85" } else { p.lane_border_opacity },
            zx + 12.0,
            zy + 8.0,
            box_w - 24.0,
            if is_pending_zone { "1" } else { p.lane_title_opacity },
            zx + box_w / 2.0,
            zy + 21.0,
            escape(zone_label),
            list.len(),
        ));

        let grid_w = (cols as f64) * node_w + (cols.saturating_sub(1) as f64) * node_gap_x;
        let grid_h = (rows as f64) * node_h + (rows.saturating_sub(1) as f64) * node_gap_y;
        let start_x = zx + (box_w - grid_w) / 2.0;
        let start_y = zy + zone_top + ((box_h - zone_top - zone_pad_bottom) - grid_h) / 2.0;
        for (idx, n) in list.iter().enumerate() {
            let row = idx / cols;
            let col = idx % cols;
            let nx = start_x + (col as f64) * (node_w + node_gap_x);
            let ny = start_y + (row as f64) * (node_h + node_gap_y);
            positions.insert(
                n.id.as_str(),
                Pos {
                    x: nx,
                    y: ny,
                    zone_idx: zi,
                    row_idx: row,
                    col_idx: col,
                },
            );
            node_zone_label.insert(n.id.as_str(), zone_label.as_str());
        }
    }

    // Draw P2P edges behind nodes; collect edge label pills for a second pass so no
    // later edge stroke crosses over an earlier pill.
    let mut edge_pills = String::with_capacity(1024);
    for e in &view_edges {
        let (Some(&sp), Some(&tp)) = (positions.get(e.source.as_str()), positions.get(e.target.as_str())) else {
            continue;
        };
        let style_lc = e.style.trim().to_ascii_lowercase();
        let status_lc = normalize_status(&e.status);
        let is_flow = style_lc == "flow";
        let is_dashed = style_lc == "dashed" || style_lc == "discovery";
        let is_bad = status_lc == "bad";

        let (stroke, sw, dash, opacity, m_start, m_end) = if is_bad {
            (p.bad, if dense { 1.8 } else { 2.2 }, " stroke-dasharray=\"5,3\"", "0.95", "qm-dot-bad", "qm-dot-bad")
        } else if is_flow {
            let thickness = 2.6 + (e.value.max(1.0).log10() * 0.75).clamp(0.0, 4.0);
            (p.flow, thickness, "", "0.96", "", "qm-arrow-flow")
        } else if is_dashed {
            (p.pending, if dense { 1.4 } else { 2.0 }, " stroke-dasharray=\"6,4\"", "0.82", "qm-dot-dashed", "qm-dot-dashed")
        } else {
            (p.edge_solid, if dense { 1.2 } else { 1.8 }, "", if dense { "0.45" } else { "0.85" }, "qm-dot-solid", "qm-dot-solid")
        };

        let scx = sp.x + node_w / 2.0;
        let scy = sp.y + node_h / 2.0;
        let tcx = tp.x + node_w / 2.0;
        let tcy = tp.y + node_h / 2.0;
        let dx_c = tcx - scx;
        let dy_c = tcy - scy;

        let (path_d, lx, ly) = if e.source == e.target {
            let d = format!(
                "M{:.1} {:.1} C{:.1} {:.1} {:.1} {:.1} {:.1} {:.1}",
                scx - 20.0, sp.y,
                scx - 34.0, sp.y - 38.0,
                scx + 34.0, sp.y - 38.0,
                scx + 20.0, sp.y,
            );
            (d, scx, sp.y - 30.0)
        } else if sp.zone_idx == tp.zone_idx && sp.col_idx == tp.col_idx && sp.row_idx.abs_diff(tp.row_idx) > 1 {
            // Same column inside a zone, skipping over intermediate cards: arc gently on the right.
            let x1 = sp.x + node_w;
            let bow = if dense { 18.0 } else { 32.0 };
            let d = format!(
                "M{x1:.1} {scy:.1} C{:.1} {scy:.1} {:.1} {tcy:.1} {x1:.1} {tcy:.1}",
                x1 + bow, x1 + bow,
            );
            (d, x1 + bow * 0.76, (scy + tcy) / 2.0)
        } else if sp.zone_idx == tp.zone_idx && sp.row_idx == tp.row_idx && sp.col_idx.abs_diff(tp.col_idx) > 1 {
            // Same row inside a zone, skipping over intermediate cards: arc gently above.
            let y1 = sp.y;
            let bow = if dense { 18.0 } else { 30.0 };
            let d = format!(
                "M{scx:.1} {y1:.1} C{scx:.1} {:.1} {tcx:.1} {:.1} {tcx:.1} {y1:.1}",
                y1 - bow, y1 - bow,
            );
            (d, (scx + tcx) / 2.0, y1 - bow * 0.76)
        } else if dx_c.abs() >= dy_c.abs() {
            // Closest horizontal sides (right<->left)
            let (x1, x2, sign) = if dx_c >= 0.0 {
                (sp.x + node_w, tp.x, 1.0)
            } else {
                (sp.x, tp.x + node_w, -1.0)
            };
            let span = ((x2 - x1).abs() * 0.45).max(20.0);
            let y_bias = if is_flow { -5.0 } else { 0.0 };
            let d = format!(
                "M{x1:.1} {:.1} C{:.1} {:.1} {:.1} {:.1} {x2:.1} {:.1}",
                scy + y_bias,
                x1 + sign * span, scy + y_bias,
                x2 - sign * span, tcy + y_bias,
                tcy + y_bias,
            );
            (d, (x1 + x2) / 2.0, (scy + tcy) / 2.0 + y_bias)
        } else {
            // Closest vertical sides (bottom<->top)
            let (y1, y2, sign) = if dy_c >= 0.0 {
                (sp.y + node_h, tp.y, 1.0)
            } else {
                (sp.y, tp.y + node_h, -1.0)
            };
            let span = ((y2 - y1).abs() * 0.45).max(20.0);
            let x_bias = if is_flow { 5.0 } else { 0.0 };
            let d = format!(
                "M{:.1} {y1:.1} C{:.1} {:.1} {:.1} {:.1} {:.1} {y2:.1}",
                scx + x_bias,
                scx + x_bias, y1 + sign * span,
                tcx + x_bias, y2 - sign * span,
                tcx + x_bias,
            );
            (d, (scx + tcx) / 2.0 + x_bias, (y1 + y2) / 2.0)
        };

        let arrow_sep = if is_flow { "\u{2192}" } else { "\u{2194}" };
        let mut tip_parts = vec![format!("{} {arrow_sep} {}", e.source, e.target)];
        if !e.endpoint.is_empty() {
            tip_parts.push(format!("Endpoint: {}", e.endpoint));
        }
        if let Some(rtt) = e.rtt_ms {
            if rtt > 0.0 {
                tip_parts.push(format!("RTT: {rtt:.1} ms"));
            }
        }
        if let Some(mbps) = e.mbps {
            if mbps > 0.0 {
                tip_parts.push(format!("{mbps:.1} Mbps"));
            }
        }
        if !e.discovery.is_empty() {
            tip_parts.push(format!("Discovery: {}", e.discovery));
        }
        if !e.tunnel_name.is_empty() || (!e.tunnel_backend.is_empty() && e.tunnel_backend != "none") {
            let b = if e.tunnel_backend.is_empty() { "tunnel" } else { e.tunnel_backend.as_str() };
            tip_parts.push(format!("Tunnel: {b} ({})", e.tunnel_name));
        }
        if !e.transport_security.is_empty() {
            tip_parts.push(format!("Transport: {}", e.transport_security));
        }
        if !e.authentication.is_empty() {
            tip_parts.push(format!("AuthN: {}", e.authentication));
        }
        if !e.authorization.is_empty() {
            tip_parts.push(format!("AuthZ: {}", e.authorization));
        }
        if !e.label.is_empty() {
            tip_parts.push(e.label.clone());
        }
        if !e.tip.is_empty() {
            tip_parts.push(e.tip.clone());
        }
        let tip = escape(&tip_parts.join(" \n"));

        let edge_detail_json = serde_json::json!({
            "source": e.source,
            "target": e.target,
            "label": e.label,
            "style": if is_flow { "flow" } else if is_dashed { "dashed" } else { "solid" },
            "status": status_lc,
            "endpoint": e.endpoint,
            "rtt_ms": e.rtt_ms,
            "mbps": e.mbps,
            "discovery": e.discovery,
            "tunnel_name": e.tunnel_name,
            "tunnel_backend": e.tunnel_backend,
            "tunnel_remote_uri": e.tunnel_remote_uri,
            "transport_security": e.transport_security,
            "authentication": e.authentication,
            "authorization": e.authorization,
            "tip": e.tip,
        })
        .to_string();
        let e_detail_attr = escape(&edge_detail_json);
        let edge_key = escape(&format!("{}--{}", e.source, e.target));

        inner.push_str(&format!(
            "<g class=\"qm-edge\" data-edge=\"{edge_key}\" data-edge-style=\"{}\" data-edge-from=\"{}\" data-edge-to=\"{}\" data-qm-edge-detail=\"{e_detail_attr}\" role=\"button\" tabindex=\"0\"><title>{tip}</title>",
            escape(if is_flow { "flow" } else if is_dashed { "dashed" } else { "solid" }),
            escape(&e.source),
            escape(&e.target),
        ));
        if is_flow {
            inner.push_str(&format!(
                "<path d=\"{path_d}\" fill=\"none\" stroke=\"{stroke}\" stroke-width=\"{:.1}\" opacity=\"0.20\" stroke-linecap=\"round\"/>",
                sw + 5.0,
            ));
        }
        let start_attr = if m_start.is_empty() {
            String::new()
        } else {
            format!(" marker-start=\"url(#{m_start})\"")
        };
        let end_attr = if m_end.is_empty() {
            String::new()
        } else {
            format!(" marker-end=\"url(#{m_end})\"")
        };
        inner.push_str(&format!(
            "<path class=\"qm-edge-line\" d=\"{path_d}\" fill=\"none\" stroke=\"{stroke}\" stroke-width=\"{sw:.1}\" opacity=\"{opacity}\"{dash} stroke-linecap=\"round\"{start_attr}{end_attr}/>\
<path class=\"qm-edge-hit\" d=\"{path_d}\" fill=\"none\" stroke=\"transparent\" stroke-width=\"14\" stroke-linecap=\"round\"/>"
        ));
        inner.push_str("</g>");
        let show_edge_label = !e.label.is_empty() && (!declutter_edge_labels || is_flow || is_bad);
        if show_edge_label {
            let lbl = truncate(&e.label, 18);
            let pw = (lbl.chars().count() as f64 * 6.0 + 12.0).max(36.0);
            let horiz_gap_too_narrow = sp.zone_idx == tp.zone_idx
                && sp.row_idx == tp.row_idx
                && sp.col_idx.abs_diff(tp.col_idx) == 1
                && (dx_c.abs() - node_w) < pw + 6.0;
            let pill_y = if horiz_gap_too_narrow {
                sp.y + node_h + 10.5
            } else {
                ly
            };
            let lstroke = if is_flow { p.flow } else if is_bad { p.bad } else if is_dashed { p.pending } else { &p.lane_border };
            let lfg = if is_flow { p.flow } else if is_bad { p.bad } else { p.ink.as_str() };
            edge_pills.push_str(&format!(
                "<g class=\"qm-s\" data-edge-label=\"{}->{}\"><title>{tip}</title>\
<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{pw:.1}\" height=\"17\" rx=\"8.5\" fill=\"{}\" stroke=\"{lstroke}\" stroke-width=\"1.1\"/>\
<text x=\"{lx:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"9.5\" font-weight=\"600\" fill=\"{lfg}\">{}</text>\
</g>",
                escape(&e.source),
                escape(&e.target),
                lx - pw / 2.0,
                pill_y - 8.5,
                p.edge_label_bg,
                pill_y + 3.2,
                escape(&lbl),
            ));
        }
    }
    inner.push_str(&edge_pills);

    // Draw equal peer cards on top (no hierarchy tiers)
    for n in &view_nodes {
        let Some(&pos) = positions.get(n.id.as_str()) else {
            continue;
        };
        let zone_label = *node_zone_label.get(n.id.as_str()).unwrap_or(&"Mesh Peers");
        let status = normalize_status(&n.status);
        let pending = is_pending_node(n);
        let is_self = is_self_node(n);
        let is_revoked = status == "bad";
        let is_focused = focus_id.as_deref() == Some(n.id.as_str()) && !focus_missed;

        let (card_fill, stroke, dash, sw, text_ink, sub_ink, icon_bg, icon_fg) = if is_self {
            (p.card.as_str(), p.coord_fill, "", 2.6, p.ink.as_str(), p.muted.as_str(), p.coord_fill, "#2E1E00")
        } else if pending {
            (p.pending_fill, p.pending, " stroke-dasharray=\"6,4\"", 2.0, p.pending_ink, p.muted.as_str(), p.pending, "#2E1E00")
        } else {
            (p.card.as_str(), p.card_border.as_str(), "", 1.7, p.ink.as_str(), p.muted.as_str(), "#2E1E00", "#FDD835")
        };

        let ep_full = if !n.endpoint.trim().is_empty() {
            Some(n.endpoint.trim().to_string())
        } else {
            extract_endpoint_from_text(&n.story).or_else(|| extract_endpoint_from_text(&n.title))
        };
        let port_tag = short_port_tag(&n.endpoint, &n.story, &n.title);

        let mut tip_lines = vec![format!("{} ({})", n.title, n.id)];
        if let Some(ref ep) = ep_full {
            tip_lines.push(format!("Endpoint: {ep}"));
        }
        tip_lines.push(format!("Zone: {zone_label} \u{00b7} Status: {}", n.status));
        if !n.source.is_empty() {
            tip_lines.push(format!("Source: {}", n.source));
        }
        if !n.mainstat.is_empty() {
            tip_lines.push(format!("Metric: {}", n.mainstat));
        }
        if let Some(rtt) = n.rtt_ms {
            tip_lines.push(format!("RTT: {rtt:.1} ms"));
        }
        if let Some(hp) = n.hops {
            tip_lines.push(format!("Hops: {hp}"));
        }
        if !n.fingerprint.is_empty() {
            tip_lines.push(format!("Fingerprint: {}", n.fingerprint));
        }
        if !n.auth_mode.is_empty() {
            tip_lines.push(format!("Auth: {}", n.auth_mode));
        }
        if let Some(tls) = n.tls {
            tip_lines.push(format!("TLS: {}", if tls { "enabled" } else { "disabled" }));
        }
        if let Some(wa) = n.writes_allowed {
            tip_lines.push(format!("Writes: {}", if wa { "allowed" } else { "read-only" }));
        }
        if !n.available_data.is_empty() {
            let names: Vec<String> = n
                .available_data
                .iter()
                .filter_map(|t| {
                    let s = t.get("schema").and_then(Json::as_str).unwrap_or("");
                    let tb = t.get("table").and_then(Json::as_str).unwrap_or("");
                    if tb.is_empty() {
                        None
                    } else if s.is_empty() {
                        Some(tb.to_string())
                    } else {
                        Some(format!("{s}.{tb}"))
                    }
                })
                .collect();
            if !names.is_empty() {
                tip_lines.push(format!("Data: {}", names.join(", ")));
            }
        }
        if !n.story.is_empty() {
            tip_lines.push(n.story.clone());
        }

        let node_detail_json = serde_json::json!({
            "id": n.id,
            "title": n.title,
            "zone": zone_label,
            "status": n.status,
            "source": n.source,
            "endpoint": ep_full.clone().unwrap_or_default(),
            "rtt_ms": n.rtt_ms,
            "hops": n.hops,
            "fingerprint": n.fingerprint,
            "auth_mode": n.auth_mode,
            "tls": n.tls,
            "writes_allowed": n.writes_allowed,
            "story": n.story,
            "available_data": n.available_data,
        })
        .to_string();

        let eid = escape(&n.id);
        let etitle = escape(&n.title);
        let etip = escape(&tip_lines.join("\n"));
        let n_detail_attr = escape(&node_detail_json);
        let focus_attr = if is_focused { " data-qm-focus=\"1\"" } else { "" };

        inner.push_str(&format!(
            "<g class=\"qm-node\" data-node=\"{eid}\" data-x=\"{eid}\" data-series=\"{eid}\" data-xtext=\"{etitle}\" data-qm-node-detail=\"{n_detail_attr}\" role=\"button\" tabindex=\"0\"{focus_attr}><title>{etip}</title>"
        ));

        // Subtle neo-brutalist offset shadow
        inner.push_str(&format!(
            "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{node_w:.1}\" height=\"{node_h:.1}\" rx=\"9\" fill=\"{}\" opacity=\"{}\"/>",
            pos.x + 2.5,
            pos.y + 3.5,
            p.shadow,
            p.shadow_opacity,
        ));

        // Focus halo
        if is_focused {
            inner.push_str(&format!(
                "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\" rx=\"12\" fill=\"none\" stroke=\"{}\" stroke-width=\"3\" opacity=\"0.9\"/>",
                pos.x - 4.5,
                pos.y - 4.5,
                node_w + 9.0,
                node_h + 9.0,
                p.flow,
            ));
        }

        // Revoked / Down crimson ring or Warn amber ring
        if is_revoked {
            inner.push_str(&format!(
                "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\" rx=\"11\" fill=\"none\" stroke=\"{}\" stroke-width=\"2.8\"/>",
                pos.x - 3.2,
                pos.y - 3.2,
                node_w + 6.4,
                node_h + 6.4,
                p.bad,
            ));
        } else if status == "warn" && !pending {
            inner.push_str(&format!(
                "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"{:.1}\" rx=\"11\" fill=\"none\" stroke=\"{}\" stroke-width=\"2.2\"/>",
                pos.x - 2.8,
                pos.y - 2.8,
                node_w + 5.6,
                node_h + 5.6,
                p.warn,
            ));
        }

        // Card body
        inner.push_str(&format!(
            "<rect class=\"qm-card\" x=\"{:.1}\" y=\"{:.1}\" width=\"{node_w:.1}\" height=\"{node_h:.1}\" rx=\"9\" fill=\"{card_fill}\" stroke=\"{stroke}\" stroke-width=\"{sw:.1}\"{dash}/>",
            pos.x, pos.y,
        ));

        // Local-session highlight strip on top of THIS NODE
        if is_self {
            inner.push_str(&format!(
                "<rect x=\"{:.1}\" y=\"{:.1}\" width=\"{:.1}\" height=\"4\" rx=\"2\" fill=\"{}\"/>",
                pos.x + 12.0,
                pos.y + 1.5,
                node_w - 24.0,
                p.coord_fill,
            ));
        }

        // Uniform peer icon medallion
        let ix = pos.x + if dense { 9.0 } else { 12.0 };
        let iy = pos.y + if dense { 9.0 } else { 14.0 };
        inner.push_str(&format!(
            "<rect x=\"{ix:.1}\" y=\"{iy:.1}\" width=\"22\" height=\"22\" rx=\"6\" fill=\"{icon_bg}\"/>{}",
            node_icon(pending, is_revoked, ix, iy, icon_fg),
        ));

        // Status dot (top-right)
        let dot_color = match status {
            "bad" => p.bad,
            "warn" => p.warn,
            _ => p.ok,
        };
        inner.push_str(&format!(
            "<circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"4.2\" fill=\"{dot_color}\" stroke=\"{card_fill}\" stroke-width=\"1.1\"/>",
            pos.x + node_w - 12.0,
            pos.y + if dense { 13.0 } else { 15.0 },
        ));

        // Node title & id (+ :port disambiguator for multi-instance same-host meshes)
        let title_txt = truncate(&n.title, if dense { 17 } else { 20 });
        let id_with_port = match port_tag {
            Some(ref pt) if !n.id.contains(pt.as_str()) => format!("{} {pt}", n.id),
            _ => n.id.clone(),
        };
        let id_txt = truncate(&id_with_port, if dense { 19 } else { 24 });
        let title_y = if dense { 19.5 } else { 24.5 };
        let id_y = if dense { 31.5 } else { 37.5 };
        let text_x = pos.x + if dense { 36.0 } else { 41.0 };
        inner.push_str(&format!(
            "<text x=\"{text_x:.1}\" y=\"{:.1}\" font-family=\"system-ui,-apple-system,Segoe UI,Roboto,sans-serif\" font-size=\"{}\" font-weight=\"700\" fill=\"{text_ink}\">{}</text>\
<text class=\"qm-s\" x=\"{text_x:.1}\" y=\"{:.1}\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"{}\" fill=\"{sub_ink}\">{}</text>",
            pos.y + title_y,
            if dense { "11.2" } else { "12.5" },
            escape(&title_txt),
            pos.y + id_y,
            if dense { "9.0" } else { "9.8" },
            escape(&id_txt),
        ));

        // Divider hairline
        let div_y = pos.y + if dense { 39.0 } else { 48.0 };
        inner.push_str(&format!(
            "<line x1=\"{:.1}\" y1=\"{div_y:.1}\" x2=\"{:.1}\" y2=\"{div_y:.1}\" stroke=\"{}\" opacity=\"0.22\" stroke-width=\"1\"/>",
            pos.x + 10.0,
            pos.x + node_w - 10.0,
            text_ink,
        ));

        // Mainstat / status text (bottom-left)
        let stat_txt = if !n.mainstat.is_empty() {
            truncate(&n.mainstat, if dense { 12 } else { 15 })
        } else if let Some(rtt) = n.rtt_ms {
            format!("{rtt:.1} ms")
        } else {
            n.status.clone()
        };
        let stat_color = if is_revoked { p.bad } else { text_ink };
        let foot_y = pos.y + if dense { 55.0 } else { 67.5 };
        inner.push_str(&format!(
            "<text x=\"{:.1}\" y=\"{foot_y:.1}\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"{}\" font-weight=\"700\" fill=\"{stat_color}\">{}</text>",
            pos.x + 10.0,
            if dense { "9.8" } else { "11" },
            escape(&stat_txt),
        ));

        // Transport badge pill (bottom-right) — "THIS NODE" for the local session node
        let (badge_txt, badge_bg, badge_fg) = if is_self {
            ("THIS NODE", p.coord_fill, "#2E1E00")
        } else {
            transport_badge(&n.source, &n.group)
        };
        let bw = (badge_txt.chars().count() as f64 * 5.8 + 10.0).max(34.0);
        let bx = pos.x + node_w - bw - 9.0;
        let by = pos.y + if dense { 44.0 } else { 55.0 };
        inner.push_str(&format!(
            "<rect x=\"{bx:.1}\" y=\"{by:.1}\" width=\"{bw:.1}\" height=\"16.5\" rx=\"4.5\" fill=\"{badge_bg}\"/>\
<text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"8.4\" font-weight=\"700\" letter-spacing=\"0.35\" fill=\"{badge_fg}\">{badge_txt}</text>",
            bx + bw / 2.0,
            by + 11.4,
        ));

        inner.push_str("</g>");
    }

    // Fit natural layout box into panel area (between header and legend)
    let avail_x = 22.0;
    let avail_y = 50.0;
    let avail_w = (w - 44.0).max(100.0);
    let avail_h = (h - 98.0).max(100.0);
    let scale = (avail_w / total_w).min(avail_h / total_h).min(1.0);
    let tx = avail_x + (avail_w - total_w * scale) / 2.0;
    let ty = avail_y + (avail_h - total_h * scale) / 2.0;

    out.push_str(&format!(
        "<g data-qm-mesh=\"1\" data-qm-w=\"{total_w:.0}\" data-qm-h=\"{total_h:.0}\"><g transform=\"translate({tx:.1} {ty:.1}) scale({scale:.4})\">{inner}</g></g>"
    ));
    draw_legend(&mut out, &p, w, h);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn light_theme() -> Theme {
        Theme {
            dark: false,
            palette: vec!["#FDD835".into(), "#00897B".into(), "#E65100".into()],
            ink: "#1A1A1A".into(),
            muted: "#5C5546".into(),
            card: "#FFFDF5".into(),
            accent: "#E65100".into(),
        }
    }

    fn dark_theme() -> Theme {
        Theme {
            dark: true,
            palette: vec!["#FDD835".into(), "#00897B".into(), "#E65100".into()],
            ink: "#F3F4F6".into(),
            muted: "#9CA3AF".into(),
            card: "#1E222A".into(),
            accent: "#FF7043".into(),
        }
    }

    fn sample_nodes() -> Vec<MeshNode> {
        vec![
            MeshNode {
                id: "hub".into(),
                title: "mac-studio".into(),
                mainstat: "127.0.0.1:19494".into(),
                status: "ok".into(),
                group: "self".into(),
                lane: "Host 127.0.0.1".into(),
                story: "127.0.0.1:19494 · This node".into(),
                rtt_ms: Some(0.0),
                hops: Some(0),
                source: "self".into(),
                endpoint: "127.0.0.1:19494".into(),
                ..Default::default()
            },
            MeshNode {
                id: "peer-eu".into(),
                title: "peer-eu".into(),
                mainstat: "1.4 ms".into(),
                status: "ok".into(),
                group: "paired".into(),
                lane: "Paired Mesh".into(),
                story: "10.0.0.2:19494 · paired".into(),
                rtt_ms: Some(1.4),
                hops: Some(1),
                source: "paired".into(),
                endpoint: "10.0.0.2:19494".into(),
                ..Default::default()
            },
            MeshNode {
                id: "peer-vpn".into(),
                title: "peer-vpn".into(),
                mainstat: "18.2 ms".into(),
                status: "ok".into(),
                group: "tunnel".into(),
                lane: "WireGuard / Tunnel".into(),
                story: "100.64.0.10:19494 via ts".into(),
                rtt_ms: Some(18.2),
                hops: Some(1),
                source: "tunnel".into(),
                endpoint: "100.64.0.10:19494".into(),
                ..Default::default()
            },
            MeshNode {
                id: "plant-de".into(),
                title: "plant-de".into(),
                mainstat: "3.8 ms".into(),
                status: "ok".into(),
                group: "dns".into(),
                lane: "DNS · mesh.local".into(),
                story: "de01.mesh.local:19494 · dns".into(),
                rtt_ms: Some(3.8),
                hops: Some(2),
                source: "dns".into(),
                endpoint: "de01.mesh.local:19494".into(),
                ..Default::default()
            },
            MeshNode {
                id: "plant-us".into(),
                title: "plant-us".into(),
                mainstat: "REVOKED".into(),
                status: "bad".into(),
                group: "ssh".into(),
                lane: "Revoked".into(),
                story: "Bastion SSH link revoked".into(),
                rtt_ms: None,
                hops: Some(-1),
                source: "ssh".into(),
                endpoint: "10.2.0.5:19494".into(),
                ..Default::default()
            },
            MeshNode {
                id: "edge-lan".into(),
                title: "edge-lan".into(),
                mainstat: "PENDING".into(),
                status: "warn".into(),
                group: "mdns".into(),
                lane: "Pending".into(),
                story: "192.168.1.42:19494 · mDNS".into(),
                rtt_ms: Some(0.9),
                hops: Some(1),
                source: "mdns".into(),
                endpoint: "192.168.1.42:19494".into(),
                ..Default::default()
            },
        ]
    }

    fn sample_edges() -> Vec<MeshEdge> {
        vec![
            MeshEdge {
                source: "hub".into(),
                target: "peer-eu".into(),
                value: 4096.0,
                label: "4.0 KB".into(),
                style: "flow".into(),
                status: "ok".into(),
                tip: "Active semi-join pushdown".into(),
                ..Default::default()
            },
            MeshEdge {
                source: "peer-eu".into(),
                target: "plant-de".into(),
                value: 65536.0,
                label: "64 KB".into(),
                style: "flow".into(),
                status: "ok".into(),
                tip: "Filtered orders stream".into(),
                ..Default::default()
            },
            MeshEdge {
                source: "hub".into(),
                target: "peer-vpn".into(),
                value: 100.0,
                label: "18 ms".into(),
                style: "solid".into(),
                status: "ok".into(),
                tip: "WireGuard link".into(),
                ..Default::default()
            },
            MeshEdge {
                source: "peer-vpn".into(),
                target: "plant-us".into(),
                value: 50.0,
                label: "revoked".into(),
                style: "solid".into(),
                status: "bad".into(),
                tip: "Revoked trust".into(),
                ..Default::default()
            },
            MeshEdge {
                source: "hub".into(),
                target: "edge-lan".into(),
                value: 10.0,
                label: "awaiting".into(),
                style: "dashed".into(),
                status: "warn".into(),
                tip: "Pending mDNS approval".into(),
                ..Default::default()
            },
        ]
    }

    fn assert_svg_safe(svg: &str) {
        let lower = svg.to_ascii_lowercase();
        for forbidden in [
            "<script",
            "<foreignobject",
            "javascript:",
            "onload=",
            "onclick=",
            "onerror=",
            "onmouseover=",
            "<!--",
            "<![cdata[",
            "http://",
            "https://",
        ] {
            assert!(
                !lower.contains(forbidden),
                "SVG contains forbidden token `{forbidden}`"
            );
        }
        assert!(svg.contains("<g "), "expected SVG group markup");
    }

    #[test]
    fn empty_graph_renders_clean_placeholder() {
        let svg = render_mesh_svg(&[], &[], None, 2, 1200, 520, &light_theme()).unwrap();
        assert_svg_safe(&svg);
        assert!(svg.contains("#FFF8E1"), "light theme uses warm cream background");
        assert!(svg.contains("No mesh nodes"), "placeholder explains empty state");
    }

    #[test]
    fn six_node_p2p_topology_groups_by_zone_with_no_hierarchy_terms() {
        let svg = render_mesh_svg(
            &sample_nodes(),
            &sample_edges(),
            None,
            2,
            1200,
            520,
            &light_theme(),
        )
        .unwrap();
        assert_svg_safe(&svg);
        for id in ["hub", "peer-eu", "peer-vpn", "plant-de", "plant-us", "edge-lan"] {
            assert!(
                svg.contains(&format!("data-node=\"{id}\"")),
                "missing click-selection attribute for `{id}`"
            );
        }
        // Zero hierarchy terms anywhere in rendered SVG
        for forbidden in ["Coordinator", "Relay", "Leaf"] {
            assert!(!svg.contains(forbidden), "P2P SVG must not contain `{forbidden}`");
        }
        // Zone boxes present
        for zone in ["Host 127.0.0.1", "Paired Mesh", "WireGuard / Tunnel", "DNS · mesh.local", "Pending", "Revoked"] {
            assert!(svg.contains(&format!("data-zone=\"{zone}\"")), "missing zone `{zone}`");
        }
        // DataZoo palette colors
        for color in ["#FFF8E1", "#FDD835", "#E65100", "#C62828", "#F59E0B"] {
            assert!(svg.contains(color), "missing DataZoo color `{color}`");
        }
        // Transport badges + THIS NODE highlight
        for badge in ["THIS NODE", "PAIR", "DNS", "WG", "SSH", "mDNS"] {
            assert!(svg.contains(badge), "missing badge `{badge}`");
        }
        // Symmetric P2P link dots (no boss->worker arrow) + directional flow arrow
        assert!(svg.contains("marker-start=\"url(#qm-dot-solid)\""), "P2P link should use undirected dots");
        assert!(svg.contains("marker-end=\"url(#qm-arrow-flow)\""), "flow edge must keep directional arrow");
        assert!(svg.contains("P2P Link"), "legend must label P2P Link");
        assert!(svg.contains("Active Query Flow"), "legend must label Active Query Flow");
        assert!(svg.contains("stroke-dasharray=\"6,4\""), "pending node must be dashed");
        assert!(svg.contains("data-qm-mesh"), "missing zoom wrapper attribute");
    }

    #[test]
    fn focus_and_hops_filter_subgraph() {
        let svg_h0 = render_mesh_svg(
            &sample_nodes(),
            &sample_edges(),
            Some("plant-de"),
            0,
            1200,
            520,
            &light_theme(),
        )
        .unwrap();
        assert!(svg_h0.contains("data-node=\"plant-de\""));
        assert!(!svg_h0.contains("data-node=\"plant-us\""));
        assert!(!svg_h0.contains("data-node=\"peer-eu\""));

        let svg_h1 = render_mesh_svg(
            &sample_nodes(),
            &sample_edges(),
            Some("plant-de"),
            1,
            1200,
            520,
            &light_theme(),
        )
        .unwrap();
        assert!(svg_h1.contains("data-node=\"plant-de\""));
        assert!(svg_h1.contains("data-node=\"peer-eu\""));
        assert!(!svg_h1.contains("data-node=\"hub\""));
        assert!(!svg_h1.contains("data-node=\"plant-us\""));

        // Unknown focus gracefully renders all nodes
        let svg_miss = render_mesh_svg(
            &sample_nodes(),
            &sample_edges(),
            Some("does-not-exist"),
            1,
            1200,
            520,
            &light_theme(),
        )
        .unwrap();
        assert!(svg_miss.contains("data-node=\"hub\""));
        assert!(svg_miss.contains("data-node=\"plant-us\""));
    }

    #[test]
    fn flow_edges_styled_burnt_orange_with_thickness() {
        let svg = render_mesh_svg(
            &sample_nodes(),
            &sample_edges(),
            None,
            2,
            1200,
            520,
            &light_theme(),
        )
        .unwrap();
        assert!(svg.contains("data-edge-style=\"flow\""), "flow edge marker missing");
        assert!(svg.contains("stroke=\"#E65100\""), "flow edge must be burnt orange");
        assert!(svg.contains("64 KB"), "flow edge label missing");
        assert!(svg.contains("qm-arrow-flow"), "flow arrow marker missing");
    }

    #[test]
    fn xml_escaping_prevents_xss_and_invalid_svg() {
        let nodes = vec![MeshNode {
            id: "n\"<1>&".into(),
            title: "<script>alert('xss')</script>".into(),
            mainstat: "100% & rising".into(),
            status: "ok".into(),
            group: "paired".into(),
            lane: "Paired Mesh".into(),
            story: "<!-- evil --><![CDATA[bad]]>".into(),
            rtt_ms: Some(1.0),
            hops: Some(1),
            source: "paired".into(),
            endpoint: String::new(),
            ..Default::default()
        }];
        let svg = render_mesh_svg(&nodes, &[], None, 2, 1200, 520, &light_theme()).unwrap();
        assert_svg_safe(&svg);
        assert!(svg.contains("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"));
        assert!(svg.contains("100% &amp; rising"));
        assert!(svg.contains("data-node=\"n&quot;&lt;1&gt;&amp;\""));
    }

    #[test]
    fn dark_and_light_themes_swap_backgrounds_and_ink() {
        let light = render_mesh_svg(&sample_nodes(), &sample_edges(), None, 2, 1200, 520, &light_theme()).unwrap();
        let dark = render_mesh_svg(&sample_nodes(), &sample_edges(), None, 2, 1200, 520, &dark_theme()).unwrap();
        assert!(light.contains("#FFF8E1"));
        assert!(dark.contains("#1E222A"));
        assert!(dark.contains("#F3F4F6"));
        assert_svg_safe(&light);
        assert_svg_safe(&dark);
    }

    #[test]
    fn contract_and_role_entry_points_work() {
        let row: Map<String, Json> = serde_json::from_value(serde_json::json!({
            "id": "hq",
            "title": "HQ",
            "mainstat": "3 peers",
            "status": "ok",
            "group": "self",
            "lane": "Host 127.0.0.1",
            "story": "Local",
            "rtt_ms": 0.0,
            "hops": 0,
            "source": "self"
        }))
        .unwrap();
        let mut opts = Map::new();
        opts.insert(
            "edges".into(),
            serde_json::json!([{"source": "hq", "target": "hq", "value": 1.0, "label": "loop", "style": "solid", "status": "ok", "tip": "self"}]),
        );
        let out = QuackMeshPlugin::render_contract(&ContractInput {
            plot: "mesh".into(),
            rows: vec![row],
            options: opts,
            width: 1200,
            height: 520,
            theme: light_theme(),
        })
        .unwrap();
        match out {
            ContractOutput::Svg(svg) => {
                assert_svg_safe(&svg);
                assert!(svg.contains("data-node=\"hq\""));
            }
            _ => panic!("expected SVG output"),
        }

        let r_out = QuackMeshPlugin::render(&RenderInput {
            columns: vec![
                anofox_viz_plugin::Column {
                    name: "id".into(),
                    role: "MESH_TOPOLOGY".into(),
                    values: vec![Json::String("edge-1".into())],
                },
                anofox_viz_plugin::Column {
                    name: "title".into(),
                    role: String::new(),
                    values: vec![Json::String("Edge One".into())],
                },
            ],
            width: 800,
            height: 400,
            theme: light_theme(),
        })
        .unwrap();
        assert_svg_safe(&r_out);
        assert!(r_out.contains("data-node=\"edge-1\""));
    }

    #[test]
    fn extract_endpoint_handles_quack_uri_schemes_and_pill_z_order() {
        assert_eq!(
            extract_endpoint_from_text("peer quack:127.0.0.1:19501 ready"),
            Some("127.0.0.1:19501".into())
        );
        assert_eq!(
            extract_endpoint_from_text("tls quacks:node.local:19494"),
            Some("node.local:19494".into())
        );
        assert_eq!(
            extract_endpoint_from_text("quack://10.0.0.2:19495"),
            Some("10.0.0.2:19495".into())
        );
        let nodes = vec![
            MeshNode {
                id: "plant-05".into(),
                title: "Plant 05".into(),
                story: "quack:127.0.0.1:19505".into(),
                lane: "Host 127.0.0.1".into(),
                status: "ok".into(),
                source: "paired".into(),
                group: "paired".into(),
                ..Default::default()
            },
            MeshNode {
                id: "hub".into(),
                title: "Hub".into(),
                story: "quacks:127.0.0.1:19501".into(),
                lane: "Host 127.0.0.1".into(),
                status: "ok".into(),
                source: "self".into(),
                group: "self".into(),
                ..Default::default()
            },
        ];
        let edges = vec![MeshEdge {
            source: "hub".into(),
            target: "plant-05".into(),
            value: 100.0,
            label: "4.2 ms".into(),
            style: "solid".into(),
            status: "ok".into(),
            tip: "link".into(),
            ..Default::default()
        }];
        let svg = render_mesh_svg(&nodes, &edges, None, 2, 1000, 480, &light_theme()).unwrap();
        assert!(svg.contains("plant-05 :19505"), "expected :19505 disambiguator on card");
        assert!(svg.contains("hub :19501"), "expected :19501 disambiguator on card");
        let last_edge_path = svg.rfind("marker-end=\"url(#").unwrap();
        let pill_pos = svg.find("data-edge-label=\"hub->plant-05\"").unwrap();
        let first_node = svg.find("data-node=\"").unwrap();
        assert!(
            last_edge_path < pill_pos && pill_pos < first_node,
            "edge label pills must render after all edge paths and before node cards"
        );
    }

    #[test]
    fn manifest_declares_role_macro_and_assets() {
        assert_eq!(QuackMeshPlugin::MANIFEST.name, "quack-mesh");
        assert_eq!(QuackMeshPlugin::MANIFEST.roles[0].token, "MESH_TOPOLOGY");
        assert_eq!(QuackMeshPlugin::MACROS[0].plot, "mesh");
        assert_eq!(QuackMeshPlugin::ASSETS.len(), 2);
    }

    fn parse_card_rects(svg: &str) -> Vec<(f64, f64, f64, f64)> {
        let mut rects = Vec::new();
        let needle = "<rect class=\"qm-card\" ";
        let mut rest = svg;
        while let Some(idx) = rest.find(needle) {
            rest = &rest[idx + needle.len()..];
            let end = rest.find("/>").unwrap();
            let attrs = &rest[..end];
            let get = |k: &str| -> f64 {
                let pat = format!("{k}=\"");
                let s = attrs.find(&pat).unwrap() + pat.len();
                let e = attrs[s..].find('"').unwrap() + s;
                attrs[s..e].parse::<f64>().unwrap()
            };
            rects.push((get("x"), get("y"), get("width"), get("height")));
            rest = &rest[end + 2..];
        }
        rects
    }

    #[test]
    fn same_host_25_node_mesh_wraps_cleanly_without_overlaps() {
        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        for i in 1..=25u32 {
            let port = 19500 + i;
            let (lane, source, status) = match i {
                1 => ("Host 127.0.0.1", "self", "ok"),
                23..=25 => ("Pending", "mdns", "warn"),
                20 => ("Host 127.0.0.1", "paired", "bad"),
                _ => ("Host 127.0.0.1", if i % 2 == 0 { "paired" } else { "dns" }, "ok"),
            };
            nodes.push(MeshNode {
                id: format!("inst-{i:02}"),
                title: format!("Node {i:02}"),
                mainstat: if status == "bad" {
                    "revoked".into()
                } else {
                    format!("{:.1} ms", 0.3 + i as f64 * 0.1)
                },
                status: status.into(),
                group: source.into(),
                lane: lane.into(),
                story: format!("Local instance 127.0.0.1:{port}"),
                rtt_ms: Some(0.3 + i as f64 * 0.1),
                hops: Some(if i == 1 { 0 } else if i <= 4 { 1 } else { 2 }),
                source: source.into(),
                endpoint: format!("127.0.0.1:{port}"),
                ..Default::default()
            });
            if i >= 2 && i <= 4 {
                edges.push(MeshEdge {
                    source: "inst-01".into(),
                    target: format!("inst-{i:02}"),
                    value: 1024.0,
                    label: format!("link-01-{i:02}"),
                    style: if i == 2 { "flow" } else { "solid" }.into(),
                    status: "ok".into(),
                    tip: format!("127.0.0.1:19501 -> 127.0.0.1:{port}"),
                    ..Default::default()
                });
            } else if i >= 5 {
                let relay = 2 + (i % 3);
                edges.push(MeshEdge {
                    source: format!("inst-{relay:02}"),
                    target: format!("inst-{i:02}"),
                    value: if i == 7 { 32768.0 } else { 128.0 },
                    label: format!("rtt-{i:02}-hidden"),
                    style: if i == 7 {
                        "flow"
                    } else if i >= 23 {
                        "dashed"
                    } else {
                        "solid"
                    }
                    .into(),
                    status: if i == 20 { "bad" } else { "ok" }.into(),
                    tip: format!("local loopback :{port}"),
                    ..Default::default()
                });
            }
        }

        let svg = render_mesh_svg(&nodes, &edges, None, 2, 1400, 680, &light_theme()).unwrap();
        assert_svg_safe(&svg);

        // Zero node collapse: all 25 nodes and all 25 :port labels present
        for i in 1..=25u32 {
            assert!(
                svg.contains(&format!("data-node=\"inst-{i:02}\"")),
                "missing node inst-{i:02}"
            );
            assert!(
                svg.contains(&format!(":{}", 19500 + i)),
                "missing port disambiguator :{}",
                19500 + i
            );
        }

        // Verify multi-column wrapping inside Host 127.0.0.1 zone and zero pairwise overlapping cards
        for forbidden in ["Coordinator", "Relay", "Leaf"] {
            assert!(!svg.contains(forbidden), "25-node P2P SVG must not contain `{forbidden}`");
        }
        let rects = parse_card_rects(&svg);
        assert_eq!(rects.len(), 25, "expected 25 rendered card rects");
        let distinct_xs: BTreeSet<i64> = rects.iter().map(|(x, _, _, _)| (*x).round() as i64).collect();
        assert!(
            distinct_xs.len() >= 5,
            "expected multi-column wrapping in dense Host 127.0.0.1 zone (got {} distinct x columns)",
            distinct_xs.len()
        );
        for i in 0..rects.len() {
            let (ax, ay, aw, ah) = rects[i];
            for j in (i + 1)..rects.len() {
                let (bx, by, bw, bh) = rects[j];
                let overlaps = ax < bx + bw && ax + aw > bx && ay < by + bh && ay + ah > by;
                assert!(
                    !overlaps,
                    "cards {i} {:?} and {j} {:?} overlap!",
                    rects[i], rects[j]
                );
            }
        }

        // Edge-label decluttering on dense graph: flow label visible, solid pill suppressed (kept in <title>)
        assert!(svg.contains(">rtt-07-hidden<"), "flow edge label must stay visible");
        assert!(!svg.contains(">rtt-08-hidden<"), "dense solid edge label pill should be decluttered");
        assert!(svg.contains("rtt-08-hidden"), "decluttered edge label must remain in <title> tooltip");

        // Ego-graph focus+hops slicing works cleanly on 25-node mesh
        let focused = render_mesh_svg(&nodes, &edges, Some("inst-07"), 1, 1200, 520, &light_theme()).unwrap();
        assert_svg_safe(&focused);
        assert!(focused.contains("data-node=\"inst-07\""));
        assert!(focused.contains("data-node=\"inst-03\""));
        assert!(!focused.contains("data-node=\"inst-25\""));
    }

    #[test]
    fn node_and_edge_emit_click_inspector_detail_payloads_and_hit_targets() {
        let row: Map<String, Json> = serde_json::from_value(serde_json::json!({
            "id": "hub",
            "title": "hub",
            "mainstat": "127.0.0.1:19501",
            "status": "ok",
            "group": "self",
            "lane": "Host 127.0.0.1",
            "story": "127.0.0.1:19501 · This node",
            "rtt_ms": 0.0,
            "hops": 0,
            "source": "self",
            "endpoint": "quack:127.0.0.1:19501",
            "fingerprint": "abcdef1234567890",
            "auth_mode": "quack_oauth",
            "tls": true,
            "writes_allowed": false,
            "available_data": "[{\"schema\":\"sap\",\"table\":\"mara\",\"columns\":[\"matnr\",\"maktx\"]}]"
        }))
        .unwrap();
        let peer: Map<String, Json> = serde_json::from_value(serde_json::json!({
            "id": "plant-17",
            "title": "plant-17",
            "status": "ok",
            "group": "tunnel",
            "lane": "WireGuard / Tunnel",
            "source": "tunnel",
            "endpoint": "quack:100.64.0.17:19494"
        }))
        .unwrap();
        let mut opts = Map::new();
        opts.insert(
            "edges".into(),
            serde_json::json!([{
                "source": "hub",
                "target": "plant-17",
                "value": 100.0,
                "label": "12.4 ms · tunnel",
                "style": "dashed",
                "status": "ok",
                "endpoint": "quack:127.0.0.1:41234",
                "rtt_ms": 12.4,
                "mbps": 100.0,
                "discovery": "tunnel",
                "tunnel_name": "ts_prod",
                "tunnel_backend": "tailscale",
                "tunnel_remote_uri": "quack:100.64.0.17:19494",
                "transport_security": "Tailscale WireGuard",
                "authentication": "quack-oauth JWT + Ed25519",
                "authorization": "quack-oauth SQL AuthZ"
            }]),
        );
        let out = QuackMeshPlugin::render_contract(&ContractInput {
            plot: "mesh".into(),
            rows: vec![row, peer],
            options: opts,
            width: 1200,
            height: 520,
            theme: light_theme(),
        })
        .unwrap();
        let ContractOutput::Svg(svg) = out else {
            panic!("expected SVG");
        };
        assert_svg_safe(&svg);
        assert!(svg.contains("class=\"qm-node\""));
        assert!(svg.contains("data-qm-node-detail=\""));
        assert!(svg.contains("class=\"qm-edge\""));
        assert!(svg.contains("class=\"qm-edge-hit\""));
        assert!(svg.contains("data-qm-edge-detail=\""));
        assert!(svg.contains("sap.mara"));
        assert!(svg.contains("abcdef1234567890"));
        assert!(svg.contains("Tailscale WireGuard"));
        assert!(svg.contains("quack-oauth SQL AuthZ"));
    }
}
