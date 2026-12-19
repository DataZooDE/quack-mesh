#pragma once

#include "quack_mesh/cost_model.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace quack_mesh {

enum class SqlValueKind {
	SQL_NULL,
	BOOLEAN,
	INT64,
	UINT64,
	DOUBLE,
	DECIMAL,
	VARCHAR,
	DATE,
	TIMESTAMP,
	BLOB
};

struct SqlValue {
	SqlValueKind kind = SqlValueKind::SQL_NULL;
	bool bool_val = false;
	int64_t int_val = 0;
	uint64_t uint_val = 0;
	double double_val = 0.0;
	std::string str_val;
	std::vector<uint8_t> blob_val;

	static SqlValue Null();
	static SqlValue Bool(bool v);
	static SqlValue Int64(int64_t v);
	static SqlValue Uint64(uint64_t v);
	static SqlValue Double(double v);
	static SqlValue Decimal(std::string decimal_text);
	static SqlValue Varchar(std::string text);
	static SqlValue Date(std::string iso_date);
	static SqlValue Timestamp(std::string iso_timestamp);
	static SqlValue Blob(std::vector<uint8_t> bytes);
};

enum class BinaryOp {
	EQ,
	NE,
	LT,
	LE,
	GT,
	GE,
	AND,
	OR,
	ADD,
	SUB,
	MUL,
	DIV,
	LIKE
};

enum class UnaryOp {
	NOT,
	IS_NULL,
	IS_NOT_NULL,
	NEGATE
};

enum class AggFunc {
	COUNT_STAR,
	COUNT,
	SUM,
	MIN,
	MAX,
	AVG
};

enum class ExprKind {
	COLUMN_REF,
	LITERAL,
	BINARY_OP,
	UNARY_OP,
	IN_LIST,
	BETWEEN,
	BLOOM_CONTAINS,
	AGGREGATE,
	UNSUPPORTED
};

struct SqlExpr;
using SqlExprPtr = std::shared_ptr<const SqlExpr>;

struct SqlExpr {
	ExprKind kind = ExprKind::UNSUPPORTED;

	// COLUMN_REF
	std::string table_alias;
	std::string column_name;

	// LITERAL
	SqlValue literal;

	// BINARY_OP
	BinaryOp binary_op = BinaryOp::EQ;
	SqlExprPtr left;
	SqlExprPtr right;

	// UNARY_OP
	UnaryOp unary_op = UnaryOp::NOT;
	SqlExprPtr child;

	// IN_LIST
	std::vector<SqlValue> in_values;
	bool negated = false;

	// BETWEEN
	SqlValue between_low;
	SqlValue between_high;

	// BLOOM_CONTAINS
	std::vector<uint8_t> bloom_blob;

	// AGGREGATE
	AggFunc agg_func = AggFunc::COUNT_STAR;
	bool agg_distinct = false;

	// UNSUPPORTED
	std::string unsupported_reason;

	static SqlExprPtr Column(std::string column_name, std::string table_alias = "");
	static SqlExprPtr Literal(SqlValue val);
	static SqlExprPtr Binary(BinaryOp op, SqlExprPtr lhs, SqlExprPtr rhs);
	static SqlExprPtr Unary(UnaryOp op, SqlExprPtr operand);
	static SqlExprPtr InList(SqlExprPtr expr, std::vector<SqlValue> values, bool negated = false);
	static SqlExprPtr Between(SqlExprPtr expr, SqlValue low, SqlValue high, bool negated = false);
	static SqlExprPtr BloomContains(std::vector<uint8_t> bloom_blob, SqlExprPtr key_expr);
	static SqlExprPtr Aggregate(AggFunc func, SqlExprPtr arg = nullptr, bool distinct = false);
	static SqlExprPtr Unsupported(std::string reason);
};

struct SelectItem {
	SqlExprPtr expr;
	std::string alias;
};

enum class JoinType {
	INNER,
	LEFT,
	SEMI
};

enum class NullsOrder {
	DEFAULT,
	NULLS_FIRST,
	NULLS_LAST
};

struct OrderByItem {
	SqlExprPtr expr;
	bool ascending = true;
	NullsOrder nulls = NullsOrder::DEFAULT;
};

struct InlineValuesSpec {
	std::string alias;
	std::vector<std::string> column_names;
	std::vector<std::vector<SqlValue>> rows;
};

enum class FragmentKind {
	TABLE_SCAN,
	INLINE_VALUES,
	FILTER,
	PROJECTION,
	JOIN,
	AGGREGATE,
	UNION_ALL,
	ORDER_BY,
	LIMIT,
	UNSUPPORTED
};

struct FragmentNode;
using FragmentNodePtr = std::shared_ptr<const FragmentNode>;

struct FragmentNode {
	FragmentKind kind = FragmentKind::UNSUPPORTED;

	// TABLE_SCAN
	std::string node_id;
	std::string schema;
	std::string table;
	std::string alias;
	std::vector<std::string> projected_columns;

	// INLINE_VALUES
	InlineValuesSpec inline_values;

	// FILTER / PROJECTION / AGGREGATE / ORDER_BY / LIMIT
	FragmentNodePtr input;

	// FILTER
	SqlExprPtr predicate;

	// PROJECTION
	std::vector<SelectItem> projections;

	// JOIN
	JoinType join_type = JoinType::INNER;
	FragmentNodePtr left;
	FragmentNodePtr right;
	SqlExprPtr join_condition;

	// AGGREGATE
	std::vector<SqlExprPtr> group_by;
	std::vector<SelectItem> aggregates;
	bool partial_aggregate = false;

	// UNION_ALL
	std::vector<FragmentNodePtr> branches;

	// ORDER_BY
	std::vector<OrderByItem> order_by;

	// LIMIT
	std::optional<uint64_t> limit;
	std::optional<uint64_t> offset;

	// UNSUPPORTED
	std::string unsupported_reason;

	static FragmentNodePtr Scan(std::string node_id, std::string schema, std::string table, std::string alias = "",
	                            std::vector<std::string> projected_columns = {});
	static FragmentNodePtr InlineValues(InlineValuesSpec spec);
	static FragmentNodePtr Filter(FragmentNodePtr input, SqlExprPtr predicate);
	static FragmentNodePtr Project(FragmentNodePtr input, std::vector<SelectItem> items);
	static FragmentNodePtr Join(JoinType type, FragmentNodePtr left, FragmentNodePtr right, SqlExprPtr condition);
	static FragmentNodePtr Aggregate(FragmentNodePtr input, std::vector<SqlExprPtr> group_by,
	                                 std::vector<SelectItem> aggregates, bool partial_aggregate = false);
	static FragmentNodePtr UnionAll(std::vector<FragmentNodePtr> branches);
	static FragmentNodePtr OrderBy(FragmentNodePtr input, std::vector<OrderByItem> order_by);
	static FragmentNodePtr Limit(FragmentNodePtr input, std::optional<uint64_t> limit,
	                             std::optional<uint64_t> offset = std::nullopt);
	static FragmentNodePtr Unsupported(std::string reason);
};

struct PartialAggregateMapping {
	std::string output_alias;
	AggFunc original_func = AggFunc::COUNT_STAR;
	std::vector<std::string> worker_columns;
	std::string coordinator_expr_sql;
};

struct DeparseOptions {
	std::string target_node_id;
	uint64_t inline_limit_bytes = kDefaultMeshInlineLimitBytes;
};

struct DeparseResult {
	bool ok = false;
	std::string sql;
	std::string error;
	std::vector<PartialAggregateMapping> partial_mappings;
};

/// Safely double-quotes an SQL identifier (`"` escaped as `""`). Rejects empty or NUL-containing names.
bool QuoteIdentifier(const std::string &ident, std::string &out, std::string &err);

/// Formats owner-local table reference stripping any remote node prefix (`"schema"."table"` or `"table"`).
bool FormatOwnerTableRef(const std::string &schema, const std::string &table, const std::string &alias,
                         std::string &out, std::string &err);

/// Formats a typed SQL literal safely (escaping strings, NULLs, dates, timestamps, numerics, blobs).
bool FormatSqlValue(const SqlValue &val, std::string &out, std::string &err);

/// Checks whether a fragment IR tree is within the deparsable subset (HLD §8.4).
bool CanDeparse(const FragmentNodePtr &root, std::string *reason_out = nullptr,
                const std::string &target_node_id = "");

/// Deparses a fragment IR tree into owner-local DuckDB SQL text.
DeparseResult DeparseFragment(const FragmentNodePtr &root, const DeparseOptions &options = {});

/// Emits `(VALUES (...), ...) AS "alias"("c1", ...)` for strategy (b) ship-small-to-large,
/// enforcing `inline_limit_bytes` (default 4 MiB per M0b R7).
bool DeparseInlineValuesRelation(const InlineValuesSpec &spec, std::string &sql_out, std::string &err,
                                 uint64_t inline_limit_bytes = kDefaultMeshInlineLimitBytes);

/// Emits `WITH "alias"("c1", ...) AS (VALUES (...), ...)` CTE form, enforcing `inline_limit_bytes`.
bool DeparseInlineValuesCte(const InlineValuesSpec &spec, std::string &sql_out, std::string &err,
                            uint64_t inline_limit_bytes = kDefaultMeshInlineLimitBytes);

/// Emits `INSERT INTO "schema"."table" ("c1", ...) VALUES (...), (...)` for `WRITE_STAGE` batches,
/// enforcing `inline_limit_bytes`.
bool DeparseWriteStageInsert(const std::string &schema, const std::string &table,
                             const std::vector<std::string> &column_names, const std::vector<std::vector<SqlValue>> &rows,
                             std::string &sql_out, std::string &err,
                             uint64_t inline_limit_bytes = kDefaultMeshInlineLimitBytes);

} // namespace quack_mesh
