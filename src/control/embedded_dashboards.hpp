#pragma once

// Auto-generated from dashboards/mesh_console.sql and dashboards/mesh_console_plugin.sql
// with live table-function calls (`FROM mesh_*()`). Re-generate when dashboards change.

namespace duckdb {

constexpr const char *kEmbeddedMeshConsoleSql = R"QM_DASH(
-- @title quack-mesh Operations Console
-- @id quack-mesh-console
-- Zero-plugin 4-tab console for quack-mesh topology, query flow tracing,
-- pending peer approvals, and visual topology planning.
-- Expects views/tables from quack-mesh (or a snapshot matching their schemas):
--   mesh_topology_nodes, mesh_topology_edges, mesh_routes, mesh_trace,
--   mesh_last_query_info, mesh_pending, mesh_doctor.

SET VARIABLE selected = NULL;
SET VARIABLE lane_filter = 'All';
SET VARIABLE source_filter = 'All';
SET VARIABLE hop_radius = '2';
SET VARIABLE pending_node = (
    SELECT node_id FROM mesh_pending() ORDER BY node_id LIMIT 1
);
SET VARIABLE plan_graph = json_object(
    'nodes', COALESCE(
        (SELECT list({'id': id, 'type': CASE
            WHEN lane = 'Coordinator' THEN 'hub'
            WHEN lane = 'Relay' THEN 'relay'
            WHEN "group" = 'dns' THEN 'dns_peer'
            WHEN "group" = 'tunnel' THEN 'tunnel_peer'
            ELSE 'plant'
        END, 'label': title})
         FROM mesh_topology_nodes()
         WHERE lane <> 'Pending'),
        []
    ),
    'edges', COALESCE(
        (SELECT list({'from': source, 'to': target})
         FROM mesh_topology_edges()
         WHERE style <> 'dashed'),
        []
    )
);

-- =============================================================================
-- Tab 1: Topology & Health
-- =============================================================================
SELECT 'Topology & Health'::TAB;

SELECT 'Mesh Overview'::GROUP, 'compact'::KPI_SIZE;

SELECT count(*) AS value ::METRIC,
       'Mesh Nodes' AS label ::LABEL
FROM mesh_topology_nodes()
WHERE lane <> 'Pending';

SELECT count(*) AS value ::METRIC,
       'Active Links' AS label ::LABEL
FROM mesh_topology_edges()
WHERE status = 'ok';

SELECT count(*) AS value ::METRIC,
       'Pending Approvals' AS label ::LABEL
FROM mesh_pending();

SELECT count(*) AS value ::METRIC,
       'Doctor Issues' AS label ::LABEL
FROM mesh_doctor()
WHERE upper(status) IN ('WARN', 'FAIL', 'BAD', 'ERROR');

SELECT 1::ENDGROUP;

SELECT v AS lane_filter ::DROPDOWN,
       lbl AS option_label ::OPTION_LABEL,
       (v = 'All') ::DEFAULT,
       'Lane' ::LABEL
FROM (VALUES
    ('All',         'All lanes'),
    ('Coordinator', 'Coordinator'),
    ('Relay',       'Relay'),
    ('Leaf',        'Leaf / Owner'),
    ('Pending',     'Pending')
) t(v, lbl);

SELECT v AS source_filter ::DROPDOWN,
       lbl AS option_label ::OPTION_LABEL,
       (v = 'All') ::DEFAULT,
       'Source' ::LABEL
FROM (VALUES
    ('All',    'All sources'),
    ('self',   'Self'),
    ('paired', 'Paired (TOFU)'),
    ('dns',    'DNS TXT'),
    ('srv',    'DNS SRV'),
    ('tunnel', 'WireGuard'),
    ('ssh',    'SSH'),
    ('mdns',   'mDNS')
) t(v, lbl);

SELECT v AS hop_radius ::BUTTONS,
       lbl AS option_label ::OPTION_LABEL,
       (v = '2') ::DEFAULT,
       'Hops' ::LABEL
FROM (VALUES
    ('99', 'All'),
    ('1',  '1 hop'),
    ('2',  '2 hops')
) t(v, lbl);

SELECT id ::DIAGRAM,
       title ::LABEL,
       CASE
           WHEN lane = 'Coordinator' THEN 'Coordinator'
           WHEN lane = 'Relay' THEN 'Relay'
           WHEN lane = 'Pending' THEN 'Pending'
           ELSE 'Leaf'
       END ::LANE,
       "group" ::CATEGORY,
       rtt_ms ::METRIC,
       status ::BADGE,
       story ::STORY,
       (SELECT list({
           'from': source,
           'to': target,
           'value': value,
           'label': label,
           'style': style,
           'status': status,
           'tip': tip
       }) FROM mesh_topology_edges()) ::EDGES,
       'Mesh Topology'::TITLE,
       'Click any node to inspect details and routes below'::SUBTITLE,
       'Coordinator:local | Relay:teal | Leaf:plant | Pending:amber'::INFO
FROM mesh_topology_nodes()
WHERE (COALESCE(getvariable('lane_filter'), 'All') = 'All' OR lane = getvariable('lane_filter'))
  AND (COALESCE(getvariable('source_filter'), 'All') = 'All' OR "group" = getvariable('source_filter'))
  AND (COALESCE(hops, 0) <= CAST(COALESCE(NULLIF(getvariable('hop_radius'), ''), '99') AS INTEGER));

SELECT id, title, lane, "group" AS source, status, mainstat, rtt_ms, hops, story,
       'Selected Node Inspector'::TITLE
FROM mesh_topology_nodes()
WHERE getvariable('selected') IS NULL OR id = getvariable('selected')
ORDER BY hops NULLS LAST, id;

SELECT dest, path, cost, hops, alt_path, reachable,
       'Active Routing Table'::TITLE
FROM mesh_routes()
WHERE getvariable('selected') IS NULL OR dest = getvariable('selected')
ORDER BY hops, dest;

SELECT check_name, status, detail,
       'mesh_doctor() Diagnostics'::TITLE
FROM mesh_doctor()
ORDER BY CASE upper(status) WHEN 'FAIL' THEN 0 WHEN 'BAD' THEN 0 WHEN 'ERROR' THEN 0 WHEN 'WARN' THEN 1 ELSE 2 END, check_name;

-- =============================================================================
-- Tab 2: Query Flow & Byte Trace
-- =============================================================================
SELECT 'Query Flow & Byte Trace'::TAB;

SELECT 'Latest Query Metrics'::GROUP, 'compact'::KPI_SIZE;

SELECT COALESCE(elapsed_ms, 0) AS value ::METRIC,
       'Last Query Time (ms)' AS label ::LABEL
FROM mesh_last_query_info()
LIMIT 1;

SELECT COALESCE(round(bytes / 1024.0, 2), 0) AS value ::METRIC,
       'Total Transferred (KB)' AS label ::LABEL
FROM mesh_last_query_info()
LIMIT 1;

SELECT COALESCE(GREATEST(len(route) - 1, 0), 0) AS value ::METRIC,
       'Hops Traversed' AS label ::LABEL
FROM mesh_last_query_info()
LIMIT 1;

SELECT 1::ENDGROUP;

SELECT id ::DIAGRAM,
       title ::LABEL,
       lane ::LANE,
       "group" ::CATEGORY,
       status ::BADGE,
       (SELECT list({
           'from': node,
           'to': peer_out,
           'value': GREATEST(bytes, 1),
           'label': printf('%.1f KB (%d rows)', bytes / 1024.0, rows),
           'style': 'flow',
           'status': CASE WHEN COALESCE(error, '') <> '' THEN 'bad' ELSE 'ok' END,
           'tip': role || ': ' || CAST(t_end - t0 AS VARCHAR) || ' ms'
       }) FROM mesh_trace() WHERE COALESCE(peer_out, '') <> '') ::EDGES,
       'Active Query Execution Flow'::TITLE,
       'Orange flow edges reflect byte volume from mesh_trace()'::SUBTITLE
FROM mesh_topology_nodes()
WHERE lane <> 'Pending';

SELECT bytes ::SANKEY,
       node ::ORIGIN,
       peer_out ::DEST,
       'Byte Volume Flow (Sankey)'::TITLE,
       'Bytes transferred per hop in the latest distributed query'::SUBTITLE
FROM mesh_trace()
WHERE bytes > 0 AND COALESCE(peer_out, '') <> '';

SELECT qid, attempt, hop, node, role, peer_in, peer_out, rows, bytes,
       (t_end - t0) AS duration_ms, error,
       'Execution Trace Details'::TITLE
FROM mesh_trace()
ORDER BY attempt, hop;

-- =============================================================================
-- Tab 3: Discovery & Approval Inbox
-- =============================================================================
SELECT 'Discovery & Approval Inbox'::TAB;

SELECT 'single'::ROWSELECT;

SELECT node_id, pubkey, advertise_uri, requested_at, status,
       'Pending & Discovered Peers'::TITLE,
       'Click a row to load it into the decision form below'::SUBTITLE
FROM mesh_pending()
ORDER BY requested_at DESC, node_id;

SELECT field AS decision ::FORM,
       type, value, options, labels, label, help,
       'Peer Trust Decision'::TITLE,
       'Approve, reject, or revoke the selected peer (writes to mesh_desired_decisions)'::SUBTITLE
FROM (VALUES
    ('action', 'buttons', 'approve',
     'approve,reject,revoke',
     'Approve,Reject,Revoke',
     'Decision',
     'Only approvers may change action on a locked server with options.writeback'),
    ('reason', 'text', '',
     NULL, NULL,
     'Reason / Ticket',
     'Recorded alongside the stamped login and timestamp')
) t(field, type, value, options, labels, label, help);

SELECT 'Record decision'::SAVE,
       'decision'::SAVE_FORM,
       'mesh_desired_decisions'::SAVE_TABLES,
       'pending_node'::SAVE_KEY;

SELECT '### Copy-Paste Trust SQL' || chr(10) ||
       '```sql' || chr(10) ||
       CASE COALESCE(getvariable('decision')->>'action', 'approve')
           WHEN 'reject' THEN
               'CALL mesh_reject(''' || COALESCE(getvariable('pending_node'), '<node_id>') || ''');'
           WHEN 'revoke' THEN
               'CALL mesh_revoke(''' || COALESCE(getvariable('pending_node'), '<node_id>') || ''', reason := ''' ||
               replace(COALESCE(getvariable('decision')->>'reason', 'revoked via console'), '''', '''''') || ''');'
           ELSE
               'CALL mesh_approve(''' || COALESCE(getvariable('pending_node'), '<node_id>') || ''');'
       END || chr(10) ||
       '```' AS md ::MARKDOWN;

-- =============================================================================
-- Tab 4: Visual Topology Planner
-- =============================================================================
SELECT 'Visual Topology Planner'::TAB;

SELECT type ::DIAGRAM_PALETTE, label, connects_to
FROM (VALUES
    ('hub',         'Coordinator Hub', ['relay', 'plant', 'dns_peer', 'tunnel_peer']),
    ('relay',       'Relay Node',      ['relay', 'plant', 'dns_peer', 'tunnel_peer']),
    ('plant',       'Plant / Owner',   []),
    ('dns_peer',    'DNS Signed Peer', ['plant']),
    ('tunnel_peer', 'WireGuard Peer',  ['relay', 'plant'])
) t(type, label, connects_to);

SELECT id ::DIAGRAM_CHECK, status, message
FROM (
    WITH RECURSIVE
    nodes AS (
        SELECT n->>'id' AS id, n->>'type' AS type
        FROM (SELECT unnest((getvariable('plan_graph')->'nodes')::JSON[]) AS n)
    ),
    edges AS (
        SELECT e->>'from' AS src, e->>'to' AS dst
        FROM (SELECT unnest((getvariable('plan_graph')->'edges')::JSON[]) AS e)
    ),
    depths(id, depth) AS (
        SELECT id, 0 FROM nodes WHERE type = 'hub'
        UNION
        SELECT e.dst, d.depth + 1
        FROM depths d
        JOIN edges e ON e.src = d.id
        WHERE d.depth < 12
    )
    -- Isolated nodes
    SELECT id, 'bad' AS status, 'isolated node — no incoming or outgoing links' AS message
    FROM nodes
    WHERE id NOT IN (SELECT src FROM edges UNION SELECT dst FROM edges)
    UNION ALL
    -- Single-relay redundancy warning (no QS1 failover)
    SELECT NULL, 'warn', 'single relay in plan — no QS1 failover path'
    WHERE (SELECT count(*) FROM nodes WHERE type = 'relay') = 1
    UNION ALL
    -- Depth > 8 warning
    SELECT id, 'warn', 'hop depth exceeds 8 (' || CAST(max(depth) AS VARCHAR) || ' hops from hub)'
    FROM depths
    GROUP BY id
    HAVING max(depth) > 8
);

SELECT n->>'id' AS id ::DIAGRAM,
       n->>'label' AS label ::LABEL,
       n->>'type' AS type ::CATEGORY,
       (SELECT list({'from': e->>'from', 'to': e->>'to'})
        FROM (SELECT unnest((getvariable('plan_graph')->'edges')::JSON[]) AS e)) ::EDGES,
       'edit' AS plan_graph ::DIAGRAM_MODE,
       'Interactive Topology Planner'::TITLE,
       'Add nodes, drag to connect, and save desired links to mesh_desired_nodes / mesh_desired_links'::SUBTITLE
FROM (SELECT unnest((getvariable('plan_graph')->'nodes')::JSON[]) AS n);

SELECT 'Save topology plan'::SAVE,
       'plan_graph'::SAVE_GRAPH,
       'mesh_desired_nodes, mesh_desired_links'::SAVE_TABLES;

SELECT '### Generated Bootstrap SQL' || chr(10) ||
       '```sql' || chr(10) ||
       COALESCE(
           (SELECT string_agg(
               'CALL mesh_link_add(''' ||
               replace(e->>'to', '''', '''''') || ''', ''quack:<host>:9494'', ''<ed25519-pubkey>''); -- ' ||
               replace(e->>'from', '''', '''''') || ' -> ' ||
               replace(e->>'to', '''', ''''''),
               chr(10)
           )
           FROM (SELECT unnest((getvariable('plan_graph')->'edges')::JSON[]) AS e)),
           '-- Add links in the planner above to generate bootstrap SQL'
       ) || chr(10) ||
       '```' AS md ::MARKDOWN;
)QM_DASH";

constexpr const char *kEmbeddedMeshConsolePluginSql = R"QM_DASH(
-- @title quack-mesh Operations Console (Plugin Edition)
-- @id quack-mesh-console-plugin
-- Enhanced 4-tab console using the quack-mesh WASM visualization plugin:
--   dashboard --plugin plugins/anofox-viz-mesh/target/wasm32-unknown-unknown/release/quack_mesh_plugin.wasm \
--             dashboards/mesh_console_plugin.sql out.html

SELECT 'quack-mesh'::REQUIRES;

SET VARIABLE selected = NULL;
SET VARIABLE lane_filter = 'All';
SET VARIABLE source_filter = 'All';
SET VARIABLE hop_radius = '2';
SET VARIABLE pending_node = (
    SELECT node_id FROM mesh_pending() ORDER BY node_id LIMIT 1
);
SET VARIABLE plan_graph = json_object(
    'nodes', COALESCE(
        (SELECT list({'id': id, 'type': CASE
            WHEN lane = 'Coordinator' THEN 'hub'
            WHEN lane = 'Relay' THEN 'relay'
            WHEN "group" = 'dns' THEN 'dns_peer'
            WHEN "group" = 'tunnel' THEN 'tunnel_peer'
            ELSE 'plant'
        END, 'label': title})
         FROM mesh_topology_nodes()
         WHERE lane <> 'Pending'),
        []
    ),
    'edges', COALESCE(
        (SELECT list({'from': source, 'to': target})
         FROM mesh_topology_edges()
         WHERE style <> 'dashed'),
        []
    )
);

-- =============================================================================
-- Tab 1: Topology & Health (DataZoo custom SVG plugin)
-- =============================================================================
SELECT 'Topology & Health'::TAB;

SELECT 'Mesh Overview'::GROUP, 'compact'::KPI_SIZE;

SELECT count(*) AS value ::METRIC,
       'Mesh Nodes' AS label ::LABEL
FROM mesh_topology_nodes()
WHERE lane <> 'Pending';

SELECT count(*) AS value ::METRIC,
       'Active Links' AS label ::LABEL
FROM mesh_topology_edges()
WHERE status = 'ok';

SELECT count(*) AS value ::METRIC,
       'Pending Approvals' AS label ::LABEL
FROM mesh_pending();

SELECT count(*) AS value ::METRIC,
       'Doctor Issues' AS label ::LABEL
FROM mesh_doctor()
WHERE upper(status) IN ('WARN', 'FAIL', 'BAD', 'ERROR');

SELECT 1::ENDGROUP;

SELECT v AS lane_filter ::DROPDOWN,
       lbl AS option_label ::OPTION_LABEL,
       (v = 'All') ::DEFAULT,
       'Lane' ::LABEL
FROM (VALUES
    ('All',         'All lanes'),
    ('Coordinator', 'Coordinator'),
    ('Relay',       'Relay'),
    ('Leaf',        'Leaf / Owner'),
    ('Pending',     'Pending')
) t(v, lbl);

SELECT v AS source_filter ::DROPDOWN,
       lbl AS option_label ::OPTION_LABEL,
       (v = 'All') ::DEFAULT,
       'Source' ::LABEL
FROM (VALUES
    ('All',    'All sources'),
    ('self',   'Self'),
    ('paired', 'Paired (TOFU)'),
    ('dns',    'DNS TXT'),
    ('srv',    'DNS SRV'),
    ('tunnel', 'WireGuard'),
    ('ssh',    'SSH'),
    ('mdns',   'mDNS')
) t(v, lbl);

SELECT v AS hop_radius ::BUTTONS,
       lbl AS option_label ::OPTION_LABEL,
       (v = '2') ::DEFAULT,
       'Hops' ::LABEL
FROM (VALUES
    ('99', 'All'),
    ('1',  '1 hop'),
    ('2',  '2 hops')
) t(v, lbl);

SELECT anofox_plot_mesh(
    n,
    edges  := (SELECT list({
        'source': source,
        'target': target,
        'value': value,
        'label': label,
        'style': style,
        'status': status,
        'tip': tip
    }) FROM mesh_topology_edges()),
    focus  := getvariable('selected'),
    hops   := CAST(COALESCE(NULLIF(getvariable('hop_radius'), ''), '2') AS INTEGER),
    width  := 1200,
    height := 520
)
FROM mesh_topology_nodes() n
WHERE (COALESCE(getvariable('lane_filter'), 'All') = 'All' OR n.lane = getvariable('lane_filter'))
  AND (COALESCE(getvariable('source_filter'), 'All') = 'All' OR n."group" = getvariable('source_filter'));

SELECT id, title, lane, "group" AS source, status, mainstat, rtt_ms, hops, story,
       'Selected Node Inspector'::TITLE
FROM mesh_topology_nodes()
WHERE getvariable('selected') IS NULL OR id = getvariable('selected')
ORDER BY hops NULLS LAST, id;

SELECT dest, path, cost, hops, alt_path, reachable,
       'Active Routing Table'::TITLE
FROM mesh_routes()
WHERE getvariable('selected') IS NULL OR dest = getvariable('selected')
ORDER BY hops, dest;

SELECT check_name, status, detail,
       'mesh_doctor() Diagnostics'::TITLE
FROM mesh_doctor()
ORDER BY CASE upper(status) WHEN 'FAIL' THEN 0 WHEN 'BAD' THEN 0 WHEN 'ERROR' THEN 0 WHEN 'WARN' THEN 1 ELSE 2 END, check_name;

-- =============================================================================
-- Tab 2: Query Flow & Byte Trace
-- =============================================================================
SELECT 'Query Flow & Byte Trace'::TAB;

SELECT 'Latest Query Metrics'::GROUP, 'compact'::KPI_SIZE;

SELECT COALESCE(elapsed_ms, 0) AS value ::METRIC,
       'Last Query Time (ms)' AS label ::LABEL
FROM mesh_last_query_info()
LIMIT 1;

SELECT COALESCE(round(bytes / 1024.0, 2), 0) AS value ::METRIC,
       'Total Transferred (KB)' AS label ::LABEL
FROM mesh_last_query_info()
LIMIT 1;

SELECT COALESCE(GREATEST(len(route) - 1, 0), 0) AS value ::METRIC,
       'Hops Traversed' AS label ::LABEL
FROM mesh_last_query_info()
LIMIT 1;

SELECT 1::ENDGROUP;

SELECT anofox_plot_mesh(
    n,
    edges  := (SELECT list({
        'source': node,
        'target': peer_out,
        'value': GREATEST(bytes, 1),
        'label': printf('%.1f KB (%d rows)', bytes / 1024.0, rows),
        'style': 'flow',
        'status': CASE WHEN COALESCE(error, '') <> '' THEN 'bad' ELSE 'ok' END,
        'tip': role || ': ' || CAST(t_end - t0 AS VARCHAR) || ' ms'
    }) FROM mesh_trace() WHERE COALESCE(peer_out, '') <> ''),
    hops   := 4,
    width  := 1200,
    height := 460
)
FROM mesh_topology_nodes() n
WHERE n.lane <> 'Pending';

SELECT bytes ::SANKEY,
       node ::ORIGIN,
       peer_out ::DEST,
       'Byte Volume Flow (Sankey)'::TITLE,
       'Bytes transferred per hop in the latest distributed query'::SUBTITLE
FROM mesh_trace()
WHERE bytes > 0 AND COALESCE(peer_out, '') <> '';

SELECT qid, attempt, hop, node, role, peer_in, peer_out, rows, bytes,
       (t_end - t0) AS duration_ms, error,
       'Execution Trace Details'::TITLE
FROM mesh_trace()
ORDER BY attempt, hop;

-- =============================================================================
-- Tab 3: Discovery & Approval Inbox
-- =============================================================================
SELECT 'Discovery & Approval Inbox'::TAB;

SELECT 'single'::ROWSELECT;

SELECT node_id, pubkey, advertise_uri, requested_at, status,
       'Pending & Discovered Peers'::TITLE,
       'Click a row to load it into the decision form below'::SUBTITLE
FROM mesh_pending()
ORDER BY requested_at DESC, node_id;

SELECT field AS decision ::FORM,
       type, value, options, labels, label, help,
       'Peer Trust Decision'::TITLE,
       'Approve, reject, or revoke the selected peer (writes to mesh_desired_decisions)'::SUBTITLE
FROM (VALUES
    ('action', 'buttons', 'approve',
     'approve,reject,revoke',
     'Approve,Reject,Revoke',
     'Decision',
     'Only approvers may change action on a locked server with options.writeback'),
    ('reason', 'text', '',
     NULL, NULL,
     'Reason / Ticket',
     'Recorded alongside the stamped login and timestamp')
) t(field, type, value, options, labels, label, help);

SELECT 'Record decision'::SAVE,
       'decision'::SAVE_FORM,
       'mesh_desired_decisions'::SAVE_TABLES,
       'pending_node'::SAVE_KEY;

SELECT '### Copy-Paste Trust SQL' || chr(10) ||
       '```sql' || chr(10) ||
       CASE COALESCE(getvariable('decision')->>'action', 'approve')
           WHEN 'reject' THEN
               'CALL mesh_reject(''' || COALESCE(getvariable('pending_node'), '<node_id>') || ''');'
           WHEN 'revoke' THEN
               'CALL mesh_revoke(''' || COALESCE(getvariable('pending_node'), '<node_id>') || ''', reason := ''' ||
               replace(COALESCE(getvariable('decision')->>'reason', 'revoked via console'), '''', '''''') || ''');'
           ELSE
               'CALL mesh_approve(''' || COALESCE(getvariable('pending_node'), '<node_id>') || ''');'
       END || chr(10) ||
       '```' AS md ::MARKDOWN;

-- =============================================================================
-- Tab 4: Visual Topology Planner
-- =============================================================================
SELECT 'Visual Topology Planner'::TAB;

SELECT type ::DIAGRAM_PALETTE, label, connects_to
FROM (VALUES
    ('hub',         'Coordinator Hub', ['relay', 'plant', 'dns_peer', 'tunnel_peer']),
    ('relay',       'Relay Node',      ['relay', 'plant', 'dns_peer', 'tunnel_peer']),
    ('plant',       'Plant / Owner',   []),
    ('dns_peer',    'DNS Signed Peer', ['plant']),
    ('tunnel_peer', 'WireGuard Peer',  ['relay', 'plant'])
) t(type, label, connects_to);

SELECT id ::DIAGRAM_CHECK, status, message
FROM (
    WITH RECURSIVE
    nodes AS (
        SELECT n->>'id' AS id, n->>'type' AS type
        FROM (SELECT unnest((getvariable('plan_graph')->'nodes')::JSON[]) AS n)
    ),
    edges AS (
        SELECT e->>'from' AS src, e->>'to' AS dst
        FROM (SELECT unnest((getvariable('plan_graph')->'edges')::JSON[]) AS e)
    ),
    depths(id, depth) AS (
        SELECT id, 0 FROM nodes WHERE type = 'hub'
        UNION
        SELECT e.dst, d.depth + 1
        FROM depths d
        JOIN edges e ON e.src = d.id
        WHERE d.depth < 12
    )
    SELECT id, 'bad' AS status, 'isolated node — no incoming or outgoing links' AS message
    FROM nodes
    WHERE id NOT IN (SELECT src FROM edges UNION SELECT dst FROM edges)
    UNION ALL
    SELECT NULL, 'warn', 'single relay in plan — no QS1 failover path'
    WHERE (SELECT count(*) FROM nodes WHERE type = 'relay') = 1
    UNION ALL
    SELECT id, 'warn', 'hop depth exceeds 8 (' || CAST(max(depth) AS VARCHAR) || ' hops from hub)'
    FROM depths
    GROUP BY id
    HAVING max(depth) > 8
);

SELECT n->>'id' AS id ::DIAGRAM,
       n->>'label' AS label ::LABEL,
       n->>'type' AS type ::CATEGORY,
       (SELECT list({'from': e->>'from', 'to': e->>'to'})
        FROM (SELECT unnest((getvariable('plan_graph')->'edges')::JSON[]) AS e)) ::EDGES,
       'edit' AS plan_graph ::DIAGRAM_MODE,
       'Interactive Topology Planner'::TITLE,
       'Add nodes, drag to connect, and save desired links to mesh_desired_nodes / mesh_desired_links'::SUBTITLE
FROM (SELECT unnest((getvariable('plan_graph')->'nodes')::JSON[]) AS n);

SELECT 'Save topology plan'::SAVE,
       'plan_graph'::SAVE_GRAPH,
       'mesh_desired_nodes, mesh_desired_links'::SAVE_TABLES;

SELECT '### Generated Bootstrap SQL' || chr(10) ||
       '```sql' || chr(10) ||
       COALESCE(
           (SELECT string_agg(
               'CALL mesh_link_add(''' ||
               replace(e->>'to', '''', '''''') || ''', ''quack:<host>:9494'', ''<ed25519-pubkey>''); -- ' ||
               replace(e->>'from', '''', '''''') || ' -> ' ||
               replace(e->>'to', '''', ''''''),
               chr(10)
           )
           FROM (SELECT unnest((getvariable('plan_graph')->'edges')::JSON[]) AS e)),
           '-- Add links in the planner above to generate bootstrap SQL'
       ) || chr(10) ||
       '```' AS md ::MARKDOWN;
)QM_DASH";

} // namespace duckdb
