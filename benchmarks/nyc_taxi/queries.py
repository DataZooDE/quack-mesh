"""Analytical query suite (Q1-Q9) and exact numerical parity verification against single-node DuckDB."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class BenchmarkQuery:
    """Definition of a single analytical benchmark query."""

    qid: str
    name: str
    sql: str
    target_bottleneck: str
    result_mode: str = "rows"  # "rows" or "stream_summary"
    top_n_key_col: int | None = None  # Column index of ORDER BY key for tie-tolerant Top-N checks
    top_n_desc: bool = True


QUERIES: tuple[BenchmarkQuery, ...] = (
    BenchmarkQuery(
        qid="Q1",
        name="Vendor partial-agg baseline",
        sql=(
            "SELECT VendorID, COUNT(*), SUM(total_amount), AVG(trip_distance) "
            "FROM all_trips GROUP BY VendorID"
        ),
        target_bottleneck="Baseline partial-agg pushdown (TryPushUnionAllPartialAggregates)",
    ),
    BenchmarkQuery(
        qid="Q2",
        name="Daily expression GROUP BY + arithmetic agg",
        sql=(
            "SELECT date_trunc('day', tpep_pickup_datetime) AS d, COUNT(*), "
            "SUM(fare_amount + tip_amount), AVG(tip_amount) "
            "FROM all_trips GROUP BY 1 ORDER BY 1"
        ),
        target_bottleneck="Expression GROUP BY + arithmetic inside aggregate (P2)",
    ),
    BenchmarkQuery(
        qid="Q3",
        name="Half-month time window + distance filter",
        sql=(
            "SELECT payment_type, COUNT(*), AVG(tip_amount) "
            "FROM all_trips "
            "WHERE tpep_pickup_datetime >= '2024-03-01' "
            "AND tpep_pickup_datetime < '2024-03-15' "
            "AND trip_distance > 5.0 "
            "GROUP BY payment_type"
        ),
        target_bottleneck="Filter pushdown + shard min/max zone-map pruning (P4)",
    ),
    BenchmarkQuery(
        qid="Q4",
        name="Global Top-20 highest total_amount",
        sql=(
            "SELECT tpep_pickup_datetime, PULocationID, DOLocationID, trip_distance, total_amount "
            "FROM all_trips ORDER BY total_amount DESC LIMIT 20"
        ),
        target_bottleneck="LOGICAL_TOP_N + Top-N below UNION ALL (P1)",
        top_n_key_col=4,
        top_n_desc=True,
    ),
    BenchmarkQuery(
        qid="Q5",
        name="Filtered zone dimension INNER JOIN (Queens)",
        sql=(
            "SELECT z.Borough, COUNT(*), SUM(t.total_amount) "
            "FROM all_trips t JOIN main.taxi_zones z ON t.PULocationID = z.LocationID "
            "WHERE z.Borough = 'Queens' GROUP BY z.Borough"
        ),
        target_bottleneck="Semi-join / IN-list pushdown into UNION ALL branches (P3)",
    ),
    BenchmarkQuery(
        qid="Q6",
        name="Zone dimension LEFT JOIN by Borough",
        sql=(
            "SELECT z.Borough, COUNT(*), AVG(t.fare_amount) "
            "FROM all_trips t LEFT JOIN main.taxi_zones z ON t.PULocationID = z.LocationID "
            "GROUP BY z.Borough"
        ),
        target_bottleneck="LEFT JOIN against sharded UNION ALL + partial-agg-before-join (P3)",
    ),
    BenchmarkQuery(
        qid="Q7",
        name="COUNT(DISTINCT) + FILTER (WHERE ...)",
        sql=(
            "SELECT payment_type, COUNT(DISTINCT PULocationID), "
            "COUNT(*) FILTER (WHERE tip_amount > 10) "
            "FROM all_trips GROUP BY payment_type"
        ),
        target_bottleneck="COUNT(DISTINCT) + FILTER (WHERE ...) partial pushdown (P2)",
    ),
    BenchmarkQuery(
        qid="Q8",
        name="Selective JFK (132) high-fare Top-50",
        sql=(
            "SELECT * FROM all_trips "
            "WHERE PULocationID = 132 AND total_amount > 150 "
            "ORDER BY tpep_pickup_datetime DESC LIMIT 50"
        ),
        target_bottleneck="Selective scan + Top-N pushdown (P1 + P4)",
        top_n_key_col=1,
        top_n_desc=True,
    ),
    BenchmarkQuery(
        qid="Q9",
        name="Large raw streaming scan (trip_distance > 12)",
        sql=(
            "SELECT tpep_pickup_datetime, PULocationID, total_amount "
            "FROM all_trips WHERE trip_distance > 12"
        ),
        target_bottleneck="Large multi-shard raw streaming throughput & peak RSS (P7)",
        result_mode="stream_summary",
    ),
)

QUERIES_BY_ID: dict[str, BenchmarkQuery] = {q.qid: q for q in QUERIES}


def select_queries(query_ids: str | list[str] | None = None) -> list[BenchmarkQuery]:
    if not query_ids:
        return list(QUERIES)
    if isinstance(query_ids, str):
        raw = [x.strip().upper() for x in query_ids.split(",") if x.strip()]
    else:
        raw = [str(x).strip().upper() for x in query_ids if str(x).strip()]
    out: list[BenchmarkQuery] = []
    for qid in raw:
        if qid not in QUERIES_BY_ID:
            raise ValueError(f"Unknown query ID {qid!r}; valid IDs: {', '.join(QUERIES_BY_ID)}")
        out.append(QUERIES_BY_ID[qid])
    return out


def _is_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def values_match(a: Any, b: Any, *, rel_tol: float = 1e-6, abs_tol: float = 1e-6) -> bool:
    if a is None or b is None:
        return a is None and b is None
    if isinstance(a, bool) or isinstance(b, bool):
        return bool(a) == bool(b)
    if _is_number(a) and _is_number(b):
        fa, fb = float(a), float(b)
        if math.isnan(fa) and math.isnan(fb):
            return True
        if math.isinf(fa) or math.isinf(fb):
            return fa == fb
        return math.isclose(fa, fb, rel_tol=rel_tol, abs_tol=abs_tol)
    return str(a) == str(b)


def _sort_key_cell(val: Any) -> tuple[int, Any]:
    if val is None:
        return (1, "")
    if isinstance(val, bool):
        return (0, int(val))
    if isinstance(val, (int, float)):
        if math.isnan(float(val)):
            return (2, 0.0)
        return (0, float(val))
    return (0, str(val))


def _sort_key_row(row: list[Any]) -> tuple[tuple[int, Any], ...]:
    return tuple(_sort_key_cell(c) for c in row)


def compare_query_results(
    query: BenchmarkQuery,
    expected: dict[str, Any],
    actual: dict[str, Any],
    *,
    rel_tol: float = 1e-6,
    abs_tol: float = 1e-6,
) -> tuple[bool, str]:
    """Compare mesh query result against single-node DuckDB oracle for exact parity."""
    if not expected.get("ok"):
        return False, f"oracle query failed: {expected.get('error')}"
    if not actual.get("ok"):
        return False, f"mesh query failed: {actual.get('error')}"

    if query.result_mode == "stream_summary":
        exp_cnt = int(expected.get("row_count", -1))
        act_cnt = int(actual.get("row_count", -1))
        if exp_cnt != act_cnt:
            return False, f"row_count mismatch: oracle={exp_cnt} vs mesh={act_cnt}"
        exp_sum = expected.get("summary") or {}
        act_sum = actual.get("summary") or {}
        for col, e_stats in exp_sum.items():
            a_stats = act_sum.get(col)
            if a_stats is None:
                return False, f"missing summary for column {col}"
            if e_stats.get("non_null") != a_stats.get("non_null"):
                return False, f"{col}.non_null mismatch: {e_stats.get('non_null')} vs {a_stats.get('non_null')}"
            for k in ("min", "max"):
                if not values_match(e_stats.get(k), a_stats.get(k), rel_tol=rel_tol, abs_tol=abs_tol):
                    return False, f"{col}.{k} mismatch: {e_stats.get(k)} vs {a_stats.get(k)}"
            if "sum" in e_stats:
                if not values_match(e_stats["sum"], a_stats.get("sum"), rel_tol=1e-5, abs_tol=1e-4):
                    return False, f"{col}.sum mismatch: {e_stats['sum']} vs {a_stats.get('sum')}"
        return True, f"exact stream parity ({act_cnt} rows)"

    exp_rows: list[list[Any]] = expected.get("rows", [])
    act_rows: list[list[Any]] = actual.get("rows", [])
    if len(exp_rows) != len(act_rows):
        return False, f"row count mismatch: oracle={len(exp_rows)} vs mesh={len(act_rows)}"
    if not exp_rows:
        return True, "exact parity (0 rows)"

    # Tie-tolerant Top-N comparison for ORDER BY ... LIMIT K queries (Q4, Q8)
    if query.top_n_key_col is not None:
        kcol = query.top_n_key_col
        for idx, (er, ar) in enumerate(zip(exp_rows, act_rows)):
            if not values_match(er[kcol], ar[kcol], rel_tol=rel_tol, abs_tol=abs_tol):
                return False, (
                    f"Top-N sort key mismatch at row {idx} col {kcol}: "
                    f"oracle={er[kcol]!r} vs mesh={ar[kcol]!r}"
                )
        # Rows strictly ahead of the boundary tie value must match as a multiset
        cutoff = exp_rows[-1][kcol]
        exp_above = sorted(
            [r for r in exp_rows if not values_match(r[kcol], cutoff, rel_tol=rel_tol, abs_tol=abs_tol)],
            key=_sort_key_row,
        )
        act_above = sorted(
            [r for r in act_rows if not values_match(r[kcol], cutoff, rel_tol=rel_tol, abs_tol=abs_tol)],
            key=_sort_key_row,
        )
        if len(exp_above) != len(act_above):
            return False, f"Top-N above-cutoff count mismatch: {len(exp_above)} vs {len(act_above)}"
        for idx, (er, ar) in enumerate(zip(exp_above, act_above)):
            if len(er) != len(ar) or not all(
                values_match(ev, av, rel_tol=rel_tol, abs_tol=abs_tol) for ev, av in zip(er, ar)
            ):
                return False, f"Top-N row mismatch above cutoff at sorted idx {idx}: oracle={er!r} vs mesh={ar!r}"
        return True, f"exact Top-N parity ({len(act_rows)} rows)"

    # General order-independent row comparison
    s_exp = sorted(exp_rows, key=_sort_key_row)
    s_act = sorted(act_rows, key=_sort_key_row)
    for idx, (er, ar) in enumerate(zip(s_exp, s_act)):
        if len(er) != len(ar):
            return False, f"column count mismatch at row {idx}: {len(er)} vs {len(ar)}"
        for cidx, (ev, av) in enumerate(zip(er, ar)):
            if not values_match(ev, av, rel_tol=rel_tol, abs_tol=abs_tol):
                return False, (
                    f"cell mismatch at sorted row {idx} col {cidx}: "
                    f"oracle={ev!r} vs mesh={av!r} (oracle_row={er!r}, mesh_row={ar!r})"
                )
    return True, f"exact parity ({len(act_rows)} rows)"
