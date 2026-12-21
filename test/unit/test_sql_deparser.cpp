#include <catch2/catch_test_macros.hpp>

#include "quack_mesh/bloom.hpp"
#include "quack_mesh/sql_deparser.hpp"

#include <cstdint>
#include <string>
#include <vector>

using namespace quack_mesh;

TEST_CASE("Identifier quoting and owner-local table reference stripping", "[sql_deparser][identifiers]") {
	std::string out;
	std::string err;

	REQUIRE(QuoteIdentifier("orders", out, err));
	REQUIRE(out == "\"orders\"");

	// Reserved keywords and embedded quotes / SQL injection payloads are safely double-quoted
	REQUIRE(QuoteIdentifier("select", out, err));
	REQUIRE(out == "\"select\"");

	REQUIRE(QuoteIdentifier("bad\"; DROP TABLE users; --", out, err));
	REQUIRE(out == "\"bad\"\"; DROP TABLE users; --\"");

	// Empty or NUL-byte identifiers are rejected
	REQUIRE_FALSE(QuoteIdentifier("", out, err));
	REQUIRE_FALSE(QuoteIdentifier(std::string("a\0b", 3), out, err));

	// Node prefix is stripped in owner-local table ref
	auto scan = FragmentNode::Scan("plant_17", "mes", "orders", "o", {"matnr", "qty"});
	auto res = DeparseFragment(scan, DeparseOptions{"plant_17"});
	REQUIRE(res.ok);
	REQUIRE(res.sql == R"(SELECT "matnr", "qty" FROM "mes"."orders" AS "o")");

	// Mismatched node ownership fails cleanly
	std::string reason;
	REQUIRE_FALSE(CanDeparse(scan, &reason, "hub"));
	auto bad_node = DeparseFragment(scan, DeparseOptions{"hub"});
	REQUIRE_FALSE(bad_node.ok);
}

TEST_CASE("SQL literal formatting escapes strings, NULLs, dates, timestamps, numerics, and blobs",
          "[sql_deparser][literals]") {
	std::string out;
	std::string err;

	REQUIRE(FormatSqlValue(SqlValue::Null(), out, err));
	REQUIRE(out == "NULL");

	REQUIRE(FormatSqlValue(SqlValue::Bool(true), out, err));
	REQUIRE(out == "TRUE");

	REQUIRE(FormatSqlValue(SqlValue::Int64(-42), out, err));
	REQUIRE(out == "-42");

	REQUIRE(FormatSqlValue(SqlValue::Uint64(18446744073709551615ULL), out, err));
	REQUIRE(out == "18446744073709551615");

	REQUIRE(FormatSqlValue(SqlValue::Decimal("12345.6789"), out, err));
	REQUIRE(out == "12345.6789");

	REQUIRE_FALSE(FormatSqlValue(SqlValue::Decimal("12.3; DROP TABLE x"), out, err));

	REQUIRE(FormatSqlValue(SqlValue::Varchar("O'Reilly; --"), out, err));
	REQUIRE(out == "'O''Reilly; --'");

	REQUIRE_FALSE(FormatSqlValue(SqlValue::Varchar(std::string("bad\0str", 7)), out, err));

	REQUIRE(FormatSqlValue(SqlValue::Date("2026-12-19"), out, err));
	REQUIRE(out == "DATE '2026-12-19'");

	REQUIRE(FormatSqlValue(SqlValue::Timestamp("2026-12-19 10:30:00.123"), out, err));
	REQUIRE(out == "TIMESTAMP '2026-12-19 10:30:00.123'");

	REQUIRE(FormatSqlValue(SqlValue::Blob({0xDE, 0xAD, 0xBE, 0xEF}), out, err));
	REQUIRE(out == "from_hex('deadbeef')");
}

TEST_CASE("Deparses scans, rich filter predicates, Bloom semi-join filter, and projections",
          "[sql_deparser][filters]") {
	BloomFilter bf(64, 0.01);
	bf.Add("MAT-001");
	const auto bloom_bytes = bf.Serialize();

	auto scan = FragmentNode::Scan("plant_17", "mes", "orders", "o");
	auto p1 = SqlExpr::Binary(BinaryOp::EQ, SqlExpr::Column("status", "o"),
	                          SqlExpr::Literal(SqlValue::Varchar("OPEN")));
	auto p2 = SqlExpr::Binary(BinaryOp::NE, SqlExpr::Column("plant", "o"),
	                          SqlExpr::Literal(SqlValue::Varchar("X")));
	auto p3 = SqlExpr::Binary(BinaryOp::GE, SqlExpr::Column("day", "o"),
	                          SqlExpr::Literal(SqlValue::Date("2026-12-01")));
	auto p4 = SqlExpr::Unary(UnaryOp::IS_NOT_NULL, SqlExpr::Column("qty", "o"));
	auto p5 = SqlExpr::InList(SqlExpr::Column("matnr", "o"),
	                          {SqlValue::Int64(101), SqlValue::Int64(202)});
	auto p6 = SqlExpr::Between(SqlExpr::Column("qty", "o"), SqlValue::Int64(1), SqlValue::Int64(100));
	auto p7 = SqlExpr::Binary(BinaryOp::LIKE, SqlExpr::Column("batch", "o"),
	                          SqlExpr::Literal(SqlValue::Varchar("B-%")));
	auto p8 = SqlExpr::BloomContains(bloom_bytes, SqlExpr::Column("matnr", "o"));
	auto p9 = SqlExpr::Unary(
	    UnaryOp::NOT,
	    SqlExpr::Binary(BinaryOp::OR,
	                    SqlExpr::Binary(BinaryOp::LT, SqlExpr::Column("prio", "o"), SqlExpr::Literal(SqlValue::Int64(0))),
	                    SqlExpr::Unary(UnaryOp::IS_NULL, SqlExpr::Column("prio", "o"))));

	auto combined = SqlExpr::Binary(
	    BinaryOp::AND, p1,
	    SqlExpr::Binary(
	        BinaryOp::AND, p2,
	        SqlExpr::Binary(
	            BinaryOp::AND, p3,
	            SqlExpr::Binary(
	                BinaryOp::AND, p4,
	                SqlExpr::Binary(
	                    BinaryOp::AND, p5,
	                    SqlExpr::Binary(BinaryOp::AND, p6,
	                                    SqlExpr::Binary(BinaryOp::AND, p7, SqlExpr::Binary(BinaryOp::AND, p8, p9))))))));

	auto filtered = FragmentNode::Filter(scan, combined);
	auto projected = FragmentNode::Project(
	    filtered, {{SqlExpr::Column("matnr", "o"), "material"},
	               {SqlExpr::Binary(BinaryOp::MUL, SqlExpr::Column("qty", "o"), SqlExpr::Literal(SqlValue::Int64(2))),
	                "double_qty"}});

	auto res = DeparseFragment(projected, DeparseOptions{"plant_17"});
	REQUIRE(res.ok);
	REQUIRE(res.sql.find(R"(FROM "mes"."orders" AS "o")") != std::string::npos);
	REQUIRE(res.sql.find(R"("o"."status" = 'OPEN')") != std::string::npos);
	REQUIRE(res.sql.find(R"("o"."plant" != 'X')") != std::string::npos);
	REQUIRE(res.sql.find(R"("o"."day" >= DATE '2026-12-01')") != std::string::npos);
	REQUIRE(res.sql.find(R"("o"."qty" IS NOT NULL)") != std::string::npos);
	REQUIRE(res.sql.find(R"("o"."matnr" IN (101, 202))") != std::string::npos);
	REQUIRE(res.sql.find(R"("o"."qty" BETWEEN 1 AND 100)") != std::string::npos);
	REQUIRE(res.sql.find(R"("o"."batch" LIKE 'B-%')") != std::string::npos);
	REQUIRE(res.sql.find("mesh_bloom_contains(from_hex('") != std::string::npos);
	REQUIRE(res.sql.find(R"(NOT ((("o"."prio" < 0) OR ("o"."prio" IS NULL))))") != std::string::npos);
	REQUIRE(res.sql.find(R"(SELECT "o"."matnr" AS "material", ("o"."qty" * 2) AS "double_qty")") != std::string::npos);
}

TEST_CASE("Deparses INNER, LEFT, and SEMI joins with owner-local SQL", "[sql_deparser][join]") {
	auto orders = FragmentNode::Scan("plant_17", "mes", "orders", "o");
	auto lines = FragmentNode::Scan("plant_17", "mes", "order_lines", "l");
	auto cond = SqlExpr::Binary(BinaryOp::EQ, SqlExpr::Column("id", "o"), SqlExpr::Column("order_id", "l"));

	SECTION("INNER JOIN") {
		auto j = FragmentNode::Join(JoinType::INNER, orders, lines, cond);
		auto proj = FragmentNode::Project(
		    j, {{SqlExpr::Column("id", "o"), "id"}, {SqlExpr::Column("sku", "l"), "sku"}});
		auto res = DeparseFragment(proj, DeparseOptions{"plant_17"});
		REQUIRE(res.ok);
		REQUIRE(res.sql ==
		        R"(SELECT "o"."id" AS "id", "l"."sku" AS "sku" FROM "mes"."orders" AS "o" INNER JOIN "mes"."order_lines" AS "l" ON ("o"."id" = "l"."order_id"))");
	}

	SECTION("LEFT JOIN preserves filtered right child inside subquery") {
		auto filtered_lines = FragmentNode::Filter(
		    lines, SqlExpr::Binary(BinaryOp::GT, SqlExpr::Column("qty", "l"), SqlExpr::Literal(SqlValue::Int64(0))));
		auto j = FragmentNode::Join(JoinType::LEFT, orders, filtered_lines, cond);
		auto res = DeparseFragment(j, DeparseOptions{"plant_17"});
		REQUIRE(res.ok);
		REQUIRE(res.sql.find(R"(LEFT JOIN (SELECT * FROM "mes"."order_lines" AS "l" WHERE ("l"."qty" > 0)) AS "l" ON)") !=
		        std::string::npos);
	}

	SECTION("SEMI JOIN renders EXISTS predicate") {
		auto j = FragmentNode::Join(JoinType::SEMI, orders, lines, cond);
		auto res = DeparseFragment(j, DeparseOptions{"plant_17"});
		REQUIRE(res.ok);
		REQUIRE(res.sql ==
		        R"(SELECT * FROM "mes"."orders" AS "o" WHERE EXISTS (SELECT 1 FROM "mes"."order_lines" AS "l" WHERE ("o"."id" = "l"."order_id")))");
	}
}

TEST_CASE("Deparses GROUP BY aggregates, partial aggregates for UNION ALL pushdown, ORDER BY, and LIMIT/OFFSET",
          "[sql_deparser][agg_union_order]") {
	auto scan = FragmentNode::Scan("plant_17", "quality", "measurements");
	auto agg = FragmentNode::Aggregate(
	    scan, {SqlExpr::Column("line_id")},
	    {{SqlExpr::Aggregate(AggFunc::COUNT_STAR), "cnt"},
	     {SqlExpr::Aggregate(AggFunc::COUNT, SqlExpr::Column("val")), "val_cnt"},
	     {SqlExpr::Aggregate(AggFunc::SUM, SqlExpr::Column("val")), "val_sum"},
	     {SqlExpr::Aggregate(AggFunc::MIN, SqlExpr::Column("val")), "val_min"},
	     {SqlExpr::Aggregate(AggFunc::MAX, SqlExpr::Column("val")), "val_max"},
	     {SqlExpr::Aggregate(AggFunc::AVG, SqlExpr::Column("val")), "val_avg"}});
	auto ordered = FragmentNode::OrderBy(
	    agg, {{SqlExpr::Column("val_sum"), false, NullsOrder::NULLS_LAST},
	          {SqlExpr::Column("line_id"), true, NullsOrder::NULLS_FIRST}});
	auto limited = FragmentNode::Limit(ordered, 25, 10);

	auto res = DeparseFragment(limited, DeparseOptions{"plant_17"});
	REQUIRE(res.ok);
	REQUIRE(
	    res.sql ==
	    R"(SELECT "line_id", COUNT(*) AS "cnt", COUNT("val") AS "val_cnt", SUM("val") AS "val_sum", MIN("val") AS "val_min", MAX("val") AS "val_max", AVG("val") AS "val_avg" FROM "quality"."measurements" GROUP BY "line_id" ORDER BY "val_sum" DESC NULLS LAST, "line_id" ASC NULLS FIRST LIMIT 25 OFFSET 10)");

	// Partial aggregate mode for UNION ALL pushdown (UC3): AVG expands to SUM + COUNT
	auto partial_agg = FragmentNode::Aggregate(
	    scan, {SqlExpr::Column("line_id")},
	    {{SqlExpr::Aggregate(AggFunc::COUNT_STAR), "cnt"},
	     {SqlExpr::Aggregate(AggFunc::SUM, SqlExpr::Column("val")), "val_sum"},
	     {SqlExpr::Aggregate(AggFunc::MIN, SqlExpr::Column("val")), "val_min"},
	     {SqlExpr::Aggregate(AggFunc::MAX, SqlExpr::Column("val")), "val_max"},
	     {SqlExpr::Aggregate(AggFunc::AVG, SqlExpr::Column("val")), "val_avg"}},
	    true);

	auto partial_res = DeparseFragment(partial_agg, DeparseOptions{"plant_17"});
	REQUIRE(partial_res.ok);
	REQUIRE(partial_res.sql.find(R"(SUM("val") AS "__partial_avg_sum_4")") != std::string::npos);
	REQUIRE(partial_res.sql.find(R"(COUNT("val") AS "__partial_avg_cnt_4")") != std::string::npos);
	REQUIRE(partial_res.partial_mappings.size() == 5);
	REQUIRE(partial_res.partial_mappings[0].coordinator_expr_sql == R"(SUM("cnt"))");
	REQUIRE(partial_res.partial_mappings[2].coordinator_expr_sql == R"(MIN("val_min"))");
	REQUIRE(partial_res.partial_mappings[3].coordinator_expr_sql == R"(MAX("val_max"))");
	REQUIRE(partial_res.partial_mappings[4].coordinator_expr_sql ==
	        R"((SUM("__partial_avg_sum_4") / NULLIF(SUM("__partial_avg_cnt_4"), 0)))");

	// DISTINCT aggregate is not algebraically decomposable into partial aggregates
	auto distinct_partial = FragmentNode::Aggregate(
	    scan, {SqlExpr::Column("line_id")},
	    {{SqlExpr::Aggregate(AggFunc::COUNT, SqlExpr::Column("val"), true), "uniq_vals"}}, true);
	REQUIRE_FALSE(CanDeparse(distinct_partial));

	// UNION ALL across two local tables
	auto b1 = FragmentNode::Scan("plant_17", "mes", "orders_2025");
	auto b2 = FragmentNode::Scan("plant_17", "mes", "orders_2026");
	auto u = FragmentNode::UnionAll({b1, b2});
	auto u_res = DeparseFragment(u, DeparseOptions{"plant_17"});
	REQUIRE(u_res.ok);
	REQUIRE(u_res.sql == R"(SELECT * FROM "mes"."orders_2025" UNION ALL SELECT * FROM "mes"."orders_2026")");
}

TEST_CASE("Deparses inline VALUES (strategy b) and WRITE_STAGE batches with mesh_inline_limit budget check",
          "[sql_deparser][values]") {
	InlineValuesSpec spec;
	spec.alias = "small_mara";
	spec.column_names = {"matnr", "mtart", "weight", "valid_on", "note", "tag"};
	spec.rows = {
	    {SqlValue::Int64(101), SqlValue::Varchar("FERT"), SqlValue::Decimal("12.50"),
	     SqlValue::Date("2026-12-01"), SqlValue::Null(), SqlValue::Blob({0x01, 0xAB})},
	    {SqlValue::Int64(102), SqlValue::Varchar("ROH'X"), SqlValue::Decimal("0.75"),
	     SqlValue::Date("2026-12-02"), SqlValue::Varchar("ok"), SqlValue::Blob({0xFF})},
	};

	std::string rel_sql;
	std::string err;
	REQUIRE(DeparseInlineValuesRelation(spec, rel_sql, err));
	REQUIRE(
	    rel_sql ==
	    R"((VALUES (101, 'FERT', 12.50, DATE '2026-12-01', NULL, from_hex('01ab')), (102, 'ROH''X', 0.75, DATE '2026-12-02', 'ok', from_hex('ff'))) AS "small_mara"("matnr", "mtart", "weight", "valid_on", "note", "tag"))");

	std::string cte_sql;
	REQUIRE(DeparseInlineValuesCte(spec, cte_sql, err));
	REQUIRE(cte_sql.rfind(R"(WITH "small_mara"("matnr", "mtart", "weight", "valid_on", "note", "tag") AS (VALUES )", 0) ==
	        0);

	std::string stage_sql;
	REQUIRE(DeparseWriteStageInsert("mesh_tmp", "q_01JG", spec.column_names, spec.rows, stage_sql, err));
	REQUIRE(stage_sql.rfind(R"(INSERT INTO "mesh_tmp"."q_01JG" ("matnr", "mtart", "weight", "valid_on", "note", "tag") VALUES )",
	                        0) == 0);

	// Enforces mesh_inline_limit byte budget (M0b R7)
	REQUIRE_FALSE(DeparseInlineValuesRelation(spec, rel_sql, err, 64));
	REQUIRE_FALSE(DeparseWriteStageInsert("mesh_tmp", "q_01JG", spec.column_names, spec.rows, stage_sql, err, 64));
}

TEST_CASE("CanDeparse cleanly rejects unsupported operators and expressions for local fallback",
          "[sql_deparser][unsupported]") {
	auto scan = FragmentNode::Scan("plant_17", "mes", "orders");

	auto bad_filter = FragmentNode::Filter(scan, SqlExpr::Unsupported("LAMBDA expression"));
	std::string reason;
	REQUIRE_FALSE(CanDeparse(bad_filter, &reason));
	REQUIRE(reason.find("LAMBDA") != std::string::npos);
	auto res1 = DeparseFragment(bad_filter);
	REQUIRE_FALSE(res1.ok);

	auto bad_op = FragmentNode::Unsupported("LogicalWindow with unsupported frame");
	REQUIRE_FALSE(CanDeparse(bad_op, &reason));
	REQUIRE(reason.find("LogicalWindow") != std::string::npos);
	auto res2 = DeparseFragment(bad_op);
	REQUIRE_FALSE(res2.ok);

	REQUIRE_FALSE(CanDeparse(nullptr, &reason));
}

TEST_CASE("Deparses Top-N (ORDER BY NULLS FIRST/LAST + LIMIT + OFFSET) and single-branch UNION ALL cleanly",
          "[sql_deparser][topn]") {
	auto scan = FragmentNode::Scan("shard_01", "main", "trips");
	auto filt = FragmentNode::Filter(
	    scan, SqlExpr::Binary(BinaryOp::EQ, SqlExpr::Column("PULocationID"), SqlExpr::Literal(SqlValue::Int64(132))));
	auto ordered = FragmentNode::OrderBy(
	    filt, {{SqlExpr::Column("total_amount"), false, NullsOrder::NULLS_LAST},
	           {SqlExpr::Column("tpep_pickup_datetime"), true, NullsOrder::NULLS_FIRST}});
	auto topn = FragmentNode::Limit(ordered, 20, 5);

	auto res = DeparseFragment(topn, DeparseOptions{"shard_01"});
	REQUIRE(res.ok);
	REQUIRE(res.sql ==
	        R"(SELECT * FROM "main"."trips" WHERE ("PULocationID" = 132) ORDER BY "total_amount" DESC NULLS LAST, "tpep_pickup_datetime" ASC NULLS FIRST LIMIT 20 OFFSET 5)");

	// Partial AVG combiner always guards division by zero with NULLIF(..., 0)
	auto partial_avg = FragmentNode::Aggregate(
	    scan, {}, {{SqlExpr::Aggregate(AggFunc::AVG, SqlExpr::Column("tip_amount")), "avg_tip"}}, true);
	auto pres = DeparseFragment(partial_avg, DeparseOptions{"shard_01"});
	REQUIRE(pres.ok);
	REQUIRE(pres.partial_mappings.size() == 1);
	REQUIRE(pres.partial_mappings[0].coordinator_expr_sql.find("NULLIF") != std::string::npos);
}
