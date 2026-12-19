#include "quack_mesh/sql_deparser.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <sstream>
#include <utility>

namespace quack_mesh {

namespace {

bool HasNullByte(const std::string &s) {
	return s.find('\0') != std::string::npos;
}

bool IsValidDecimalText(const std::string &s) {
	if (s.empty() || HasNullByte(s)) {
		return false;
	}
	size_t i = 0;
	if (s[i] == '+' || s[i] == '-') {
		++i;
	}
	bool has_digits = false;
	bool seen_dot = false;
	for (; i < s.size(); ++i) {
		unsigned char c = static_cast<unsigned char>(s[i]);
		if (c >= '0' && c <= '9') {
			has_digits = true;
		} else if (c == '.' && !seen_dot) {
			seen_dot = true;
		} else {
			return false;
		}
	}
	return has_digits;
}

std::string EscapeSingleQuoted(const std::string &s) {
	std::string out;
	out.reserve(s.size() + 2);
	out.push_back('\'');
	for (char c : s) {
		if (c == '\'') {
			out.push_back('\'');
		}
		out.push_back(c);
	}
	out.push_back('\'');
	return out;
}

std::string BytesToLowerHex(const std::vector<uint8_t> &bytes) {
	static constexpr char kHex[] = "0123456789abcdef";
	std::string out;
	out.reserve(bytes.size() * 2);
	for (uint8_t b : bytes) {
		out.push_back(kHex[(b >> 4U) & 0x0FU]);
		out.push_back(kHex[b & 0x0FU]);
	}
	return out;
}

const char *BinaryOpSymbol(BinaryOp op) {
	switch (op) {
	case BinaryOp::EQ:
		return "=";
	case BinaryOp::NE:
		return "!=";
	case BinaryOp::LT:
		return "<";
	case BinaryOp::LE:
		return "<=";
	case BinaryOp::GT:
		return ">";
	case BinaryOp::GE:
		return ">=";
	case BinaryOp::AND:
		return "AND";
	case BinaryOp::OR:
		return "OR";
	case BinaryOp::ADD:
		return "+";
	case BinaryOp::SUB:
		return "-";
	case BinaryOp::MUL:
		return "*";
	case BinaryOp::DIV:
		return "/";
	case BinaryOp::LIKE:
		return "LIKE";
	}
	return "=";
}

const char *AggFuncName(AggFunc func) {
	switch (func) {
	case AggFunc::COUNT_STAR:
	case AggFunc::COUNT:
		return "COUNT";
	case AggFunc::SUM:
		return "SUM";
	case AggFunc::MIN:
		return "MIN";
	case AggFunc::MAX:
		return "MAX";
	case AggFunc::AVG:
		return "AVG";
	}
	return "COUNT";
}

bool ValidateExpr(const SqlExprPtr &expr, std::string &err) {
	if (!expr) {
		err = "null SQL expression";
		return false;
	}

	std::string tmp;
	switch (expr->kind) {
	case ExprKind::COLUMN_REF:
		if (!expr->table_alias.empty() && !QuoteIdentifier(expr->table_alias, tmp, err)) {
			return false;
		}
		return QuoteIdentifier(expr->column_name, tmp, err);
	case ExprKind::LITERAL:
		return FormatSqlValue(expr->literal, tmp, err);
	case ExprKind::BINARY_OP:
		return ValidateExpr(expr->left, err) && ValidateExpr(expr->right, err);
	case ExprKind::UNARY_OP:
		return ValidateExpr(expr->child, err);
	case ExprKind::IN_LIST:
		if (!ValidateExpr(expr->child, err)) {
			return false;
		}
		for (const auto &v : expr->in_values) {
			if (!FormatSqlValue(v, tmp, err)) {
				return false;
			}
		}
		return true;
	case ExprKind::BETWEEN:
		return ValidateExpr(expr->child, err) && FormatSqlValue(expr->between_low, tmp, err) &&
		       FormatSqlValue(expr->between_high, tmp, err);
	case ExprKind::BLOOM_CONTAINS:
		if (expr->bloom_blob.empty()) {
			err = "BLOOM_CONTAINS bloom_blob cannot be empty";
			return false;
		}
		return ValidateExpr(expr->child, err);
	case ExprKind::AGGREGATE:
		if (expr->agg_func == AggFunc::COUNT_STAR) {
			return true;
		}
		return ValidateExpr(expr->child, err);
	case ExprKind::UNSUPPORTED:
		err = expr->unsupported_reason.empty() ? "unsupported SQL expression"
		                                       : ("unsupported SQL expression: " + expr->unsupported_reason);
		return false;
	}
	err = "unknown SQL expression kind";
	return false;
}

bool ValidateInlineValuesSpec(const InlineValuesSpec &spec, std::string &err) {
	if (spec.column_names.empty()) {
		err = "inline VALUES requires at least one column name";
		return false;
	}
	if (spec.rows.empty()) {
		err = "inline VALUES requires at least one row";
		return false;
	}
	std::string tmp;
	if (!spec.alias.empty() && !QuoteIdentifier(spec.alias, tmp, err)) {
		return false;
	}
	for (const auto &col : spec.column_names) {
		if (!QuoteIdentifier(col, tmp, err)) {
			return false;
		}
	}
	for (size_t r = 0; r < spec.rows.size(); ++r) {
		if (spec.rows[r].size() != spec.column_names.size()) {
			err = "inline VALUES row column count mismatch";
			return false;
		}
		for (const auto &val : spec.rows[r]) {
			if (!FormatSqlValue(val, tmp, err)) {
				return false;
			}
		}
	}
	return true;
}

bool ValidateFragment(const FragmentNodePtr &node, const std::string &target_node_id, std::string &err) {
	if (!node) {
		err = "null fragment node";
		return false;
	}

	std::string tmp;
	switch (node->kind) {
	case FragmentKind::TABLE_SCAN:
		if (!target_node_id.empty() && !node->node_id.empty() && node->node_id != target_node_id) {
			err = "fragment scan belongs to node '" + node->node_id + "', expected '" + target_node_id + "'";
			return false;
		}
		if (!FormatOwnerTableRef(node->schema, node->table, node->alias, tmp, err)) {
			return false;
		}
		for (const auto &col : node->projected_columns) {
			if (!QuoteIdentifier(col, tmp, err)) {
				return false;
			}
		}
		return true;

	case FragmentKind::INLINE_VALUES:
		return ValidateInlineValuesSpec(node->inline_values, err);

	case FragmentKind::FILTER:
		return ValidateFragment(node->input, target_node_id, err) && ValidateExpr(node->predicate, err);

	case FragmentKind::PROJECTION:
		if (!ValidateFragment(node->input, target_node_id, err) || node->projections.empty()) {
			if (err.empty()) {
				err = "projection requires at least one select item";
			}
			return false;
		}
		for (const auto &item : node->projections) {
			if (!ValidateExpr(item.expr, err)) {
				return false;
			}
			if (!item.alias.empty() && !QuoteIdentifier(item.alias, tmp, err)) {
				return false;
			}
		}
		return true;

	case FragmentKind::JOIN:
		return ValidateFragment(node->left, target_node_id, err) &&
		       ValidateFragment(node->right, target_node_id, err) && ValidateExpr(node->join_condition, err);

	case FragmentKind::AGGREGATE:
		if (!ValidateFragment(node->input, target_node_id, err)) {
			return false;
		}
		if (node->group_by.empty() && node->aggregates.empty()) {
			err = "aggregate requires group_by or aggregate items";
			return false;
		}
		for (const auto &g : node->group_by) {
			if (!ValidateExpr(g, err)) {
				return false;
			}
		}
		for (const auto &agg : node->aggregates) {
			if (!ValidateExpr(agg.expr, err)) {
				return false;
			}
			if (!agg.alias.empty() && !QuoteIdentifier(agg.alias, tmp, err)) {
				return false;
			}
			if (node->partial_aggregate) {
				if (agg.expr->kind != ExprKind::AGGREGATE || agg.expr->agg_distinct) {
					err = "partial aggregate pushdown does not support DISTINCT or non-aggregate items";
					return false;
				}
				if (agg.alias.empty()) {
					err = "partial aggregate item requires an output alias";
					return false;
				}
			}
		}
		return true;

	case FragmentKind::UNION_ALL:
		if (node->branches.empty()) {
			err = "UNION ALL requires at least one branch";
			return false;
		}
		for (const auto &b : node->branches) {
			if (!ValidateFragment(b, target_node_id, err)) {
				return false;
			}
		}
		return true;

	case FragmentKind::ORDER_BY:
		if (!ValidateFragment(node->input, target_node_id, err) || node->order_by.empty()) {
			if (err.empty()) {
				err = "ORDER BY requires at least one sort item";
			}
			return false;
		}
		for (const auto &item : node->order_by) {
			if (!ValidateExpr(item.expr, err)) {
				return false;
			}
		}
		return true;

	case FragmentKind::LIMIT:
		return ValidateFragment(node->input, target_node_id, err);

	case FragmentKind::UNSUPPORTED:
		err = node->unsupported_reason.empty() ? "unsupported fragment operator"
		                                       : ("unsupported fragment operator: " + node->unsupported_reason);
		return false;
	}

	err = "unknown fragment operator";
	return false;
}

bool DeparseExpr(const SqlExprPtr &expr, std::string &out, std::string &err) {
	if (!expr) {
		err = "null SQL expression";
		return false;
	}

	switch (expr->kind) {
	case ExprKind::COLUMN_REF: {
		std::string col_q;
		if (!QuoteIdentifier(expr->column_name, col_q, err)) {
			return false;
		}
		if (!expr->table_alias.empty()) {
			std::string alias_q;
			if (!QuoteIdentifier(expr->table_alias, alias_q, err)) {
				return false;
			}
			out = alias_q + "." + col_q;
		} else {
			out = col_q;
		}
		return true;
	}

	case ExprKind::LITERAL:
		return FormatSqlValue(expr->literal, out, err);

	case ExprKind::BINARY_OP: {
		std::string lhs;
		std::string rhs;
		if (!DeparseExpr(expr->left, lhs, err) || !DeparseExpr(expr->right, rhs, err)) {
			return false;
		}
		out = "(" + lhs + " " + BinaryOpSymbol(expr->binary_op) + " " + rhs + ")";
		return true;
	}

	case ExprKind::UNARY_OP: {
		std::string inner;
		if (!DeparseExpr(expr->child, inner, err)) {
			return false;
		}
		switch (expr->unary_op) {
		case UnaryOp::NOT:
			out = "(NOT (" + inner + "))";
			return true;
		case UnaryOp::IS_NULL:
			out = "(" + inner + " IS NULL)";
			return true;
		case UnaryOp::IS_NOT_NULL:
			out = "(" + inner + " IS NOT NULL)";
			return true;
		case UnaryOp::NEGATE:
			out = "(-(" + inner + "))";
			return true;
		}
		err = "unknown unary operator";
		return false;
	}

	case ExprKind::IN_LIST: {
		std::string lhs;
		if (!DeparseExpr(expr->child, lhs, err)) {
			return false;
		}
		if (expr->in_values.empty()) {
			out = expr->negated ? ("(CASE WHEN " + lhs + " IS NULL THEN NULL ELSE TRUE END)")
			                    : ("(CASE WHEN " + lhs + " IS NULL THEN NULL ELSE FALSE END)");
			return true;
		}
		std::string list_sql;
		for (size_t i = 0; i < expr->in_values.size(); ++i) {
			if (i > 0) {
				list_sql += ", ";
			}
			std::string lit;
			if (!FormatSqlValue(expr->in_values[i], lit, err)) {
				return false;
			}
			list_sql += lit;
		}
		out = "(" + lhs + (expr->negated ? " NOT IN (" : " IN (") + list_sql + "))";
		return true;
	}

	case ExprKind::BETWEEN: {
		std::string target;
		std::string low_sql;
		std::string high_sql;
		if (!DeparseExpr(expr->child, target, err) || !FormatSqlValue(expr->between_low, low_sql, err) ||
		    !FormatSqlValue(expr->between_high, high_sql, err)) {
			return false;
		}
		out = "(" + target + (expr->negated ? " NOT BETWEEN " : " BETWEEN ") + low_sql + " AND " + high_sql + ")";
		return true;
	}

	case ExprKind::BLOOM_CONTAINS: {
		if (expr->bloom_blob.empty()) {
			err = "BLOOM_CONTAINS bloom_blob cannot be empty";
			return false;
		}
		std::string key_sql;
		if (!DeparseExpr(expr->child, key_sql, err)) {
			return false;
		}
		out = "mesh_bloom_contains(from_hex('" + BytesToLowerHex(expr->bloom_blob) + "'), " + key_sql + ")";
		return true;
	}

	case ExprKind::AGGREGATE: {
		if (expr->agg_func == AggFunc::COUNT_STAR) {
			out = "COUNT(*)";
			return true;
		}
		std::string arg_sql;
		if (!DeparseExpr(expr->child, arg_sql, err)) {
			return false;
		}
		out = std::string(AggFuncName(expr->agg_func)) + "(" + (expr->agg_distinct ? "DISTINCT " : "") + arg_sql + ")";
		return true;
	}

	case ExprKind::UNSUPPORTED:
		err = expr->unsupported_reason.empty() ? "unsupported SQL expression" : expr->unsupported_reason;
		return false;
	}

	err = "unknown SQL expression kind";
	return false;
}

struct QueryBlock {
	bool is_bare_source = false;
	bool is_union = false;
	bool has_explicit_select = false;
	std::string preferred_alias;
	std::string from_sql;
	std::string select_list_sql = "*";
	std::vector<std::string> where_preds;
	std::vector<std::string> group_by_sql;
	std::vector<std::string> order_by_sql;
	std::optional<uint64_t> limit;
	std::optional<uint64_t> offset;
	std::string union_sql;
};

struct DeparseContext {
	size_t next_subquery_id = 0;
	std::vector<PartialAggregateMapping> partial_mappings;

	std::string NextSubqueryAlias() {
		return "_q" + std::to_string(next_subquery_id++);
	}
};

std::string RenderQueryBlock(const QueryBlock &qb) {
	if (qb.is_union) {
		return qb.union_sql;
	}
	std::string sql = "SELECT " + qb.select_list_sql + " FROM " + qb.from_sql;
	if (!qb.where_preds.empty()) {
		sql += " WHERE ";
		for (size_t i = 0; i < qb.where_preds.size(); ++i) {
			if (i > 0) {
				sql += " AND ";
			}
			sql += qb.where_preds[i];
		}
	}
	if (!qb.group_by_sql.empty()) {
		sql += " GROUP BY ";
		for (size_t i = 0; i < qb.group_by_sql.size(); ++i) {
			if (i > 0) {
				sql += ", ";
			}
			sql += qb.group_by_sql[i];
		}
	}
	if (!qb.order_by_sql.empty()) {
		sql += " ORDER BY ";
		for (size_t i = 0; i < qb.order_by_sql.size(); ++i) {
			if (i > 0) {
				sql += ", ";
			}
			sql += qb.order_by_sql[i];
		}
	}
	if (qb.limit.has_value()) {
		sql += " LIMIT " + std::to_string(*qb.limit);
	}
	if (qb.offset.has_value()) {
		sql += " OFFSET " + std::to_string(*qb.offset);
	}
	return sql;
}

bool WrapInSubquery(const QueryBlock &inner, DeparseContext &ctx, QueryBlock &wrapped_out, std::string &err) {
	const std::string alias = inner.preferred_alias.empty() ? ctx.NextSubqueryAlias() : inner.preferred_alias;
	std::string alias_q;
	if (!QuoteIdentifier(alias, alias_q, err)) {
		return false;
	}
	QueryBlock outer;
	outer.preferred_alias = alias;
	outer.from_sql = "(" + RenderQueryBlock(inner) + ") AS " + alias_q;
	wrapped_out = std::move(outer);
	return true;
}

bool RenderJoinSide(const QueryBlock &side, DeparseContext &ctx, std::string &out, std::string &err) {
	if (side.is_bare_source) {
		out = side.from_sql;
		return true;
	}
	const std::string alias = side.preferred_alias.empty() ? ctx.NextSubqueryAlias() : side.preferred_alias;
	std::string alias_q;
	if (!QuoteIdentifier(alias, alias_q, err)) {
		return false;
	}
	out = "(" + RenderQueryBlock(side) + ") AS " + alias_q;
	return true;
}

bool FormatValuesTupleRows(const std::vector<std::vector<SqlValue>> &rows, std::string &out, std::string &err) {
	out.clear();
	for (size_t r = 0; r < rows.size(); ++r) {
		if (r > 0) {
			out += ", ";
		}
		out.push_back('(');
		for (size_t c = 0; c < rows[r].size(); ++c) {
			if (c > 0) {
				out += ", ";
			}
			std::string lit;
			if (!FormatSqlValue(rows[r][c], lit, err)) {
				return false;
			}
			out += lit;
		}
		out.push_back(')');
	}
	return true;
}

bool FormatQuotedColumnList(const std::vector<std::string> &cols, std::string &out, std::string &err) {
	out.clear();
	for (size_t i = 0; i < cols.size(); ++i) {
		if (i > 0) {
			out += ", ";
		}
		std::string q;
		if (!QuoteIdentifier(cols[i], q, err)) {
			return false;
		}
		out += q;
	}
	return true;
}

bool DeparseNode(const FragmentNodePtr &node, DeparseContext &ctx, QueryBlock &out, std::string &err) {
	switch (node->kind) {
	case FragmentKind::TABLE_SCAN: {
		QueryBlock qb;
		if (!FormatOwnerTableRef(node->schema, node->table, node->alias, qb.from_sql, err)) {
			return false;
		}
		qb.preferred_alias = node->alias;
		if (!node->projected_columns.empty()) {
			if (!FormatQuotedColumnList(node->projected_columns, qb.select_list_sql, err)) {
				return false;
			}
			qb.has_explicit_select = true;
			qb.is_bare_source = false;
		} else {
			qb.is_bare_source = true;
		}
		out = std::move(qb);
		return true;
	}

	case FragmentKind::INLINE_VALUES: {
		QueryBlock qb;
		std::string cols_sql;
		std::string rows_sql;
		if (!FormatQuotedColumnList(node->inline_values.column_names, cols_sql, err) ||
		    !FormatValuesTupleRows(node->inline_values.rows, rows_sql, err)) {
			return false;
		}
		const std::string alias =
		    node->inline_values.alias.empty() ? ctx.NextSubqueryAlias() : node->inline_values.alias;
		std::string alias_q;
		if (!QuoteIdentifier(alias, alias_q, err)) {
			return false;
		}
		qb.from_sql = "(VALUES " + rows_sql + ") AS " + alias_q + "(" + cols_sql + ")";
		qb.preferred_alias = alias;
		qb.is_bare_source = true;
		out = std::move(qb);
		return true;
	}

	case FragmentKind::FILTER: {
		QueryBlock qb;
		if (!DeparseNode(node->input, ctx, qb, err)) {
			return false;
		}
		if (qb.is_union || qb.has_explicit_select || !qb.group_by_sql.empty() || !qb.order_by_sql.empty() ||
		    qb.limit.has_value() || qb.offset.has_value()) {
			if (!WrapInSubquery(qb, ctx, qb, err)) {
				return false;
			}
		}
		std::string pred_sql;
		if (!DeparseExpr(node->predicate, pred_sql, err)) {
			return false;
		}
		qb.where_preds.push_back(std::move(pred_sql));
		qb.is_bare_source = false;
		out = std::move(qb);
		return true;
	}

	case FragmentKind::PROJECTION: {
		QueryBlock qb;
		if (!DeparseNode(node->input, ctx, qb, err)) {
			return false;
		}
		if (qb.is_union || qb.has_explicit_select || !qb.group_by_sql.empty() || !qb.order_by_sql.empty() ||
		    qb.limit.has_value() || qb.offset.has_value()) {
			if (!WrapInSubquery(qb, ctx, qb, err)) {
				return false;
			}
		}
		std::string sel;
		for (size_t i = 0; i < node->projections.size(); ++i) {
			if (i > 0) {
				sel += ", ";
			}
			std::string expr_sql;
			if (!DeparseExpr(node->projections[i].expr, expr_sql, err)) {
				return false;
			}
			sel += expr_sql;
			if (!node->projections[i].alias.empty()) {
				std::string alias_q;
				if (!QuoteIdentifier(node->projections[i].alias, alias_q, err)) {
					return false;
				}
				sel += " AS " + alias_q;
			}
		}
		qb.select_list_sql = std::move(sel);
		qb.has_explicit_select = true;
		qb.is_bare_source = false;
		out = std::move(qb);
		return true;
	}

	case FragmentKind::JOIN: {
		QueryBlock ql;
		QueryBlock qr;
		if (!DeparseNode(node->left, ctx, ql, err) || !DeparseNode(node->right, ctx, qr, err)) {
			return false;
		}
		std::string cond_sql;
		if (!DeparseExpr(node->join_condition, cond_sql, err)) {
			return false;
		}

		if (node->join_type == JoinType::SEMI) {
			if (ql.is_union || ql.has_explicit_select || !ql.group_by_sql.empty() || !ql.order_by_sql.empty() ||
			    ql.limit.has_value() || ql.offset.has_value()) {
				if (!WrapInSubquery(ql, ctx, ql, err)) {
					return false;
				}
			}
			std::string right_from;
			if (!RenderJoinSide(qr, ctx, right_from, err)) {
				return false;
			}
			ql.where_preds.push_back("EXISTS (SELECT 1 FROM " + right_from + " WHERE " + cond_sql + ")");
			ql.is_bare_source = false;
			ql.preferred_alias.clear();
			out = std::move(ql);
			return true;
		}

		std::string left_from;
		std::string right_from;
		if (!RenderJoinSide(ql, ctx, left_from, err) || !RenderJoinSide(qr, ctx, right_from, err)) {
			return false;
		}
		QueryBlock joined;
		const char *join_kw = (node->join_type == JoinType::LEFT) ? " LEFT JOIN " : " INNER JOIN ";
		joined.from_sql = left_from + join_kw + right_from + " ON " + cond_sql;
		joined.is_bare_source = false;
		out = std::move(joined);
		return true;
	}

	case FragmentKind::AGGREGATE: {
		QueryBlock qb;
		if (!DeparseNode(node->input, ctx, qb, err)) {
			return false;
		}
		if (qb.is_union || qb.has_explicit_select || !qb.group_by_sql.empty() || !qb.order_by_sql.empty() ||
		    qb.limit.has_value() || qb.offset.has_value()) {
			if (!WrapInSubquery(qb, ctx, qb, err)) {
				return false;
			}
		}

		std::vector<std::string> select_parts;
		for (const auto &g : node->group_by) {
			std::string g_sql;
			if (!DeparseExpr(g, g_sql, err)) {
				return false;
			}
			qb.group_by_sql.push_back(g_sql);
			select_parts.push_back(std::move(g_sql));
		}

		for (size_t i = 0; i < node->aggregates.size(); ++i) {
			const auto &agg = node->aggregates[i];
			if (!node->partial_aggregate) {
				std::string agg_sql;
				if (!DeparseExpr(agg.expr, agg_sql, err)) {
					return false;
				}
				if (!agg.alias.empty()) {
					std::string alias_q;
					if (!QuoteIdentifier(agg.alias, alias_q, err)) {
						return false;
					}
					agg_sql += " AS " + alias_q;
				}
				select_parts.push_back(std::move(agg_sql));
				continue;
			}

			PartialAggregateMapping map;
			map.output_alias = agg.alias;
			map.original_func = agg.expr->agg_func;

			std::string out_alias_q;
			if (!QuoteIdentifier(agg.alias, out_alias_q, err)) {
				return false;
			}

			if (agg.expr->agg_func == AggFunc::AVG) {
				std::string arg_sql;
				if (!DeparseExpr(agg.expr->child, arg_sql, err)) {
					return false;
				}
				const std::string sum_col = "__partial_avg_sum_" + std::to_string(i);
				const std::string cnt_col = "__partial_avg_cnt_" + std::to_string(i);
				std::string sum_q;
				std::string cnt_q;
				if (!QuoteIdentifier(sum_col, sum_q, err) || !QuoteIdentifier(cnt_col, cnt_q, err)) {
					return false;
				}
				select_parts.push_back("SUM(" + arg_sql + ") AS " + sum_q);
				select_parts.push_back("COUNT(" + arg_sql + ") AS " + cnt_q);
				map.worker_columns = {sum_col, cnt_col};
				map.coordinator_expr_sql = "(SUM(" + sum_q + ") / NULLIF(SUM(" + cnt_q + "), 0))";
			} else {
				std::string agg_sql;
				if (!DeparseExpr(agg.expr, agg_sql, err)) {
					return false;
				}
				select_parts.push_back(agg_sql + " AS " + out_alias_q);
				map.worker_columns = {agg.alias};
				const char *comb_fn = "SUM";
				if (agg.expr->agg_func == AggFunc::MIN) {
					comb_fn = "MIN";
				} else if (agg.expr->agg_func == AggFunc::MAX) {
					comb_fn = "MAX";
				}
				map.coordinator_expr_sql = std::string(comb_fn) + "(" + out_alias_q + ")";
			}
			ctx.partial_mappings.push_back(std::move(map));
		}

		qb.select_list_sql.clear();
		for (size_t i = 0; i < select_parts.size(); ++i) {
			if (i > 0) {
				qb.select_list_sql += ", ";
			}
			qb.select_list_sql += select_parts[i];
		}
		qb.has_explicit_select = true;
		qb.is_bare_source = false;
		qb.preferred_alias.clear();
		out = std::move(qb);
		return true;
	}

	case FragmentKind::UNION_ALL: {
		std::string union_sql;
		for (size_t i = 0; i < node->branches.size(); ++i) {
			if (i > 0) {
				union_sql += " UNION ALL ";
			}
			QueryBlock b;
			if (!DeparseNode(node->branches[i], ctx, b, err)) {
				return false;
			}
			const bool needs_parens = b.is_union || !b.order_by_sql.empty() || b.limit.has_value() || b.offset.has_value();
			const std::string rendered = RenderQueryBlock(b);
			union_sql += needs_parens ? ("(" + rendered + ")") : rendered;
		}
		QueryBlock qb;
		qb.is_union = true;
		qb.union_sql = std::move(union_sql);
		out = std::move(qb);
		return true;
	}

	case FragmentKind::ORDER_BY: {
		QueryBlock qb;
		if (!DeparseNode(node->input, ctx, qb, err)) {
			return false;
		}
		if (qb.is_union || !qb.order_by_sql.empty() || qb.limit.has_value() || qb.offset.has_value()) {
			if (!WrapInSubquery(qb, ctx, qb, err)) {
				return false;
			}
		}
		for (const auto &item : node->order_by) {
			std::string item_sql;
			if (!DeparseExpr(item.expr, item_sql, err)) {
				return false;
			}
			item_sql += item.ascending ? " ASC" : " DESC";
			if (item.nulls == NullsOrder::NULLS_FIRST) {
				item_sql += " NULLS FIRST";
			} else if (item.nulls == NullsOrder::NULLS_LAST) {
				item_sql += " NULLS LAST";
			}
			qb.order_by_sql.push_back(std::move(item_sql));
		}
		qb.is_bare_source = false;
		out = std::move(qb);
		return true;
	}

	case FragmentKind::LIMIT: {
		QueryBlock qb;
		if (!DeparseNode(node->input, ctx, qb, err)) {
			return false;
		}
		if (qb.is_union || qb.limit.has_value() || qb.offset.has_value()) {
			if (!WrapInSubquery(qb, ctx, qb, err)) {
				return false;
			}
		}
		qb.limit = node->limit;
		qb.offset = node->offset;
		qb.is_bare_source = false;
		out = std::move(qb);
		return true;
	}

	case FragmentKind::UNSUPPORTED:
		err = node->unsupported_reason.empty() ? "unsupported fragment operator" : node->unsupported_reason;
		return false;
	}

	err = "unknown fragment operator";
	return false;
}

} // namespace

SqlValue SqlValue::Null() {
	return SqlValue{};
}

SqlValue SqlValue::Bool(bool v) {
	SqlValue val;
	val.kind = SqlValueKind::BOOLEAN;
	val.bool_val = v;
	return val;
}

SqlValue SqlValue::Int64(int64_t v) {
	SqlValue val;
	val.kind = SqlValueKind::INT64;
	val.int_val = v;
	return val;
}

SqlValue SqlValue::Uint64(uint64_t v) {
	SqlValue val;
	val.kind = SqlValueKind::UINT64;
	val.uint_val = v;
	return val;
}

SqlValue SqlValue::Double(double v) {
	SqlValue val;
	val.kind = SqlValueKind::DOUBLE;
	val.double_val = v;
	return val;
}

SqlValue SqlValue::Decimal(std::string decimal_text) {
	SqlValue val;
	val.kind = SqlValueKind::DECIMAL;
	val.str_val = std::move(decimal_text);
	return val;
}

SqlValue SqlValue::Varchar(std::string text) {
	SqlValue val;
	val.kind = SqlValueKind::VARCHAR;
	val.str_val = std::move(text);
	return val;
}

SqlValue SqlValue::Date(std::string iso_date) {
	SqlValue val;
	val.kind = SqlValueKind::DATE;
	val.str_val = std::move(iso_date);
	return val;
}

SqlValue SqlValue::Timestamp(std::string iso_timestamp) {
	SqlValue val;
	val.kind = SqlValueKind::TIMESTAMP;
	val.str_val = std::move(iso_timestamp);
	return val;
}

SqlValue SqlValue::Blob(std::vector<uint8_t> bytes) {
	SqlValue val;
	val.kind = SqlValueKind::BLOB;
	val.blob_val = std::move(bytes);
	return val;
}

SqlExprPtr SqlExpr::Column(std::string column_name, std::string table_alias) {
	auto e = std::make_shared<SqlExpr>();
	e->kind = ExprKind::COLUMN_REF;
	e->column_name = std::move(column_name);
	e->table_alias = std::move(table_alias);
	return e;
}

SqlExprPtr SqlExpr::Literal(SqlValue val) {
	auto e = std::make_shared<SqlExpr>();
	e->kind = ExprKind::LITERAL;
	e->literal = std::move(val);
	return e;
}

SqlExprPtr SqlExpr::Binary(BinaryOp op, SqlExprPtr lhs, SqlExprPtr rhs) {
	auto e = std::make_shared<SqlExpr>();
	e->kind = ExprKind::BINARY_OP;
	e->binary_op = op;
	e->left = std::move(lhs);
	e->right = std::move(rhs);
	return e;
}

SqlExprPtr SqlExpr::Unary(UnaryOp op, SqlExprPtr operand) {
	auto e = std::make_shared<SqlExpr>();
	e->kind = ExprKind::UNARY_OP;
	e->unary_op = op;
	e->child = std::move(operand);
	return e;
}

SqlExprPtr SqlExpr::InList(SqlExprPtr expr, std::vector<SqlValue> values, bool negated) {
	auto e = std::make_shared<SqlExpr>();
	e->kind = ExprKind::IN_LIST;
	e->child = std::move(expr);
	e->in_values = std::move(values);
	e->negated = negated;
	return e;
}

SqlExprPtr SqlExpr::Between(SqlExprPtr expr, SqlValue low, SqlValue high, bool negated) {
	auto e = std::make_shared<SqlExpr>();
	e->kind = ExprKind::BETWEEN;
	e->child = std::move(expr);
	e->between_low = std::move(low);
	e->between_high = std::move(high);
	e->negated = negated;
	return e;
}

SqlExprPtr SqlExpr::BloomContains(std::vector<uint8_t> bloom_blob, SqlExprPtr key_expr) {
	auto e = std::make_shared<SqlExpr>();
	e->kind = ExprKind::BLOOM_CONTAINS;
	e->bloom_blob = std::move(bloom_blob);
	e->child = std::move(key_expr);
	return e;
}

SqlExprPtr SqlExpr::Aggregate(AggFunc func, SqlExprPtr arg, bool distinct) {
	auto e = std::make_shared<SqlExpr>();
	e->kind = ExprKind::AGGREGATE;
	e->agg_func = func;
	e->child = std::move(arg);
	e->agg_distinct = distinct;
	return e;
}

SqlExprPtr SqlExpr::Unsupported(std::string reason) {
	auto e = std::make_shared<SqlExpr>();
	e->kind = ExprKind::UNSUPPORTED;
	e->unsupported_reason = std::move(reason);
	return e;
}

FragmentNodePtr FragmentNode::Scan(std::string node_id, std::string schema, std::string table, std::string alias,
                                     std::vector<std::string> projected_columns) {
	auto n = std::make_shared<FragmentNode>();
	n->kind = FragmentKind::TABLE_SCAN;
	n->node_id = std::move(node_id);
	n->schema = std::move(schema);
	n->table = std::move(table);
	n->alias = std::move(alias);
	n->projected_columns = std::move(projected_columns);
	return n;
}

FragmentNodePtr FragmentNode::InlineValues(InlineValuesSpec spec) {
	auto n = std::make_shared<FragmentNode>();
	n->kind = FragmentKind::INLINE_VALUES;
	n->inline_values = std::move(spec);
	return n;
}

FragmentNodePtr FragmentNode::Filter(FragmentNodePtr input, SqlExprPtr predicate) {
	auto n = std::make_shared<FragmentNode>();
	n->kind = FragmentKind::FILTER;
	n->input = std::move(input);
	n->predicate = std::move(predicate);
	return n;
}

FragmentNodePtr FragmentNode::Project(FragmentNodePtr input, std::vector<SelectItem> items) {
	auto n = std::make_shared<FragmentNode>();
	n->kind = FragmentKind::PROJECTION;
	n->input = std::move(input);
	n->projections = std::move(items);
	return n;
}

FragmentNodePtr FragmentNode::Join(JoinType type, FragmentNodePtr left, FragmentNodePtr right, SqlExprPtr condition) {
	auto n = std::make_shared<FragmentNode>();
	n->kind = FragmentKind::JOIN;
	n->join_type = type;
	n->left = std::move(left);
	n->right = std::move(right);
	n->join_condition = std::move(condition);
	return n;
}

FragmentNodePtr FragmentNode::Aggregate(FragmentNodePtr input, std::vector<SqlExprPtr> group_by,
                                          std::vector<SelectItem> aggregates, bool partial_aggregate) {
	auto n = std::make_shared<FragmentNode>();
	n->kind = FragmentKind::AGGREGATE;
	n->input = std::move(input);
	n->group_by = std::move(group_by);
	n->aggregates = std::move(aggregates);
	n->partial_aggregate = partial_aggregate;
	return n;
}

FragmentNodePtr FragmentNode::UnionAll(std::vector<FragmentNodePtr> branches) {
	auto n = std::make_shared<FragmentNode>();
	n->kind = FragmentKind::UNION_ALL;
	n->branches = std::move(branches);
	return n;
}

FragmentNodePtr FragmentNode::OrderBy(FragmentNodePtr input, std::vector<OrderByItem> order_by) {
	auto n = std::make_shared<FragmentNode>();
	n->kind = FragmentKind::ORDER_BY;
	n->input = std::move(input);
	n->order_by = std::move(order_by);
	return n;
}

FragmentNodePtr FragmentNode::Limit(FragmentNodePtr input, std::optional<uint64_t> limit,
                                      std::optional<uint64_t> offset) {
	auto n = std::make_shared<FragmentNode>();
	n->kind = FragmentKind::LIMIT;
	n->input = std::move(input);
	n->limit = limit;
	n->offset = offset;
	return n;
}

FragmentNodePtr FragmentNode::Unsupported(std::string reason) {
	auto n = std::make_shared<FragmentNode>();
	n->kind = FragmentKind::UNSUPPORTED;
	n->unsupported_reason = std::move(reason);
	return n;
}

bool QuoteIdentifier(const std::string &ident, std::string &out, std::string &err) {
	err.clear();
	if (ident.empty() || HasNullByte(ident)) {
		err = "SQL identifier cannot be empty or contain NUL bytes";
		return false;
	}
	out.clear();
	out.reserve(ident.size() + 2);
	out.push_back('"');
	for (char c : ident) {
		if (c == '"') {
			out.push_back('"');
		}
		out.push_back(c);
	}
	out.push_back('"');
	return true;
}

bool FormatOwnerTableRef(const std::string &schema, const std::string &table, const std::string &alias,
                         std::string &out, std::string &err) {
	err.clear();
	std::string table_q;
	if (!QuoteIdentifier(table, table_q, err)) {
		return false;
	}
	std::string ref;
	if (!schema.empty()) {
		std::string schema_q;
		if (!QuoteIdentifier(schema, schema_q, err)) {
			return false;
		}
		ref = schema_q + "." + table_q;
	} else {
		ref = table_q;
	}
	if (!alias.empty()) {
		std::string alias_q;
		if (!QuoteIdentifier(alias, alias_q, err)) {
			return false;
		}
		ref += " AS " + alias_q;
	}
	out = std::move(ref);
	return true;
}

bool FormatSqlValue(const SqlValue &val, std::string &out, std::string &err) {
	err.clear();
	switch (val.kind) {
	case SqlValueKind::SQL_NULL:
		out = "NULL";
		return true;
	case SqlValueKind::BOOLEAN:
		out = val.bool_val ? "TRUE" : "FALSE";
		return true;
	case SqlValueKind::INT64:
		out = std::to_string(val.int_val);
		return true;
	case SqlValueKind::UINT64:
		out = std::to_string(val.uint_val);
		return true;
	case SqlValueKind::DOUBLE: {
		if (std::isnan(val.double_val)) {
			out = "'NaN'::DOUBLE";
			return true;
		}
		if (std::isinf(val.double_val)) {
			out = (val.double_val > 0.0) ? "'Infinity'::DOUBLE" : "'-Infinity'::DOUBLE";
			return true;
		}
		char buf[64];
		std::snprintf(buf, sizeof(buf), "%.17g", val.double_val);
		out = buf;
		if (out.find('.') == std::string::npos && out.find('e') == std::string::npos &&
		    out.find('E') == std::string::npos) {
			out += ".0";
		}
		return true;
	}
	case SqlValueKind::DECIMAL:
		if (!IsValidDecimalText(val.str_val)) {
			err = "invalid DECIMAL literal text";
			return false;
		}
		out = val.str_val;
		return true;
	case SqlValueKind::VARCHAR:
		if (HasNullByte(val.str_val)) {
			err = "VARCHAR literal cannot contain NUL bytes";
			return false;
		}
		out = EscapeSingleQuoted(val.str_val);
		return true;
	case SqlValueKind::DATE:
		if (val.str_val.empty() || HasNullByte(val.str_val)) {
			err = "DATE literal cannot be empty or contain NUL bytes";
			return false;
		}
		out = "DATE " + EscapeSingleQuoted(val.str_val);
		return true;
	case SqlValueKind::TIMESTAMP:
		if (val.str_val.empty() || HasNullByte(val.str_val)) {
			err = "TIMESTAMP literal cannot be empty or contain NUL bytes";
			return false;
		}
		out = "TIMESTAMP " + EscapeSingleQuoted(val.str_val);
		return true;
	case SqlValueKind::BLOB:
		out = "from_hex('" + BytesToLowerHex(val.blob_val) + "')";
		return true;
	}
	err = "unknown SqlValueKind";
	return false;
}

bool CanDeparse(const FragmentNodePtr &root, std::string *reason_out, const std::string &target_node_id) {
	std::string err;
	bool ok = ValidateFragment(root, target_node_id, err);
	if (reason_out != nullptr) {
		*reason_out = ok ? "" : err;
	}
	return ok;
}

DeparseResult DeparseFragment(const FragmentNodePtr &root, const DeparseOptions &options) {
	DeparseResult res;
	if (!ValidateFragment(root, options.target_node_id, res.error)) {
		res.ok = false;
		return res;
	}

	DeparseContext ctx;
	QueryBlock qb;
	if (!DeparseNode(root, ctx, qb, res.error)) {
		res.ok = false;
		return res;
	}

	res.sql = RenderQueryBlock(qb);
	if (res.sql.size() > options.inline_limit_bytes) {
		res.ok = false;
		res.sql.clear();
		res.error = "deparsed fragment SQL exceeds inline_limit_bytes";
		return res;
	}

	res.partial_mappings = std::move(ctx.partial_mappings);
	res.ok = true;
	return res;
}

bool DeparseInlineValuesRelation(const InlineValuesSpec &spec, std::string &sql_out, std::string &err,
                                 uint64_t inline_limit_bytes) {
	sql_out.clear();
	err.clear();
	if (spec.alias.empty()) {
		err = "inline VALUES relation requires a non-empty alias";
		return false;
	}
	if (!ValidateInlineValuesSpec(spec, err)) {
		return false;
	}
	std::string alias_q;
	std::string cols_sql;
	std::string rows_sql;
	if (!QuoteIdentifier(spec.alias, alias_q, err) || !FormatQuotedColumnList(spec.column_names, cols_sql, err) ||
	    !FormatValuesTupleRows(spec.rows, rows_sql, err)) {
		return false;
	}
	sql_out = "(VALUES " + rows_sql + ") AS " + alias_q + "(" + cols_sql + ")";
	if (sql_out.size() > inline_limit_bytes) {
		sql_out.clear();
		err = "inline VALUES SQL exceeds mesh_inline_limit";
		return false;
	}
	return true;
}

bool DeparseInlineValuesCte(const InlineValuesSpec &spec, std::string &sql_out, std::string &err,
                            uint64_t inline_limit_bytes) {
	sql_out.clear();
	err.clear();
	if (spec.alias.empty()) {
		err = "inline VALUES CTE requires a non-empty alias";
		return false;
	}
	if (!ValidateInlineValuesSpec(spec, err)) {
		return false;
	}
	std::string alias_q;
	std::string cols_sql;
	std::string rows_sql;
	if (!QuoteIdentifier(spec.alias, alias_q, err) || !FormatQuotedColumnList(spec.column_names, cols_sql, err) ||
	    !FormatValuesTupleRows(spec.rows, rows_sql, err)) {
		return false;
	}
	sql_out = "WITH " + alias_q + "(" + cols_sql + ") AS (VALUES " + rows_sql + ")";
	if (sql_out.size() > inline_limit_bytes) {
		sql_out.clear();
		err = "inline VALUES CTE exceeds mesh_inline_limit";
		return false;
	}
	return true;
}

bool DeparseWriteStageInsert(const std::string &schema, const std::string &table,
                             const std::vector<std::string> &column_names,
                             const std::vector<std::vector<SqlValue>> &rows, std::string &sql_out, std::string &err,
                             uint64_t inline_limit_bytes) {
	sql_out.clear();
	err.clear();
	InlineValuesSpec spec{"_stage", column_names, rows};
	if (!ValidateInlineValuesSpec(spec, err)) {
		return false;
	}
	std::string table_ref;
	std::string cols_sql;
	std::string rows_sql;
	if (!FormatOwnerTableRef(schema, table, "", table_ref, err) ||
	    !FormatQuotedColumnList(column_names, cols_sql, err) || !FormatValuesTupleRows(rows, rows_sql, err)) {
		return false;
	}
	sql_out = "INSERT INTO " + table_ref + " (" + cols_sql + ") VALUES " + rows_sql;
	if (sql_out.size() > inline_limit_bytes) {
		sql_out.clear();
		err = "WRITE_STAGE INSERT SQL exceeds mesh_inline_limit";
		return false;
	}
	return true;
}

} // namespace quack_mesh
