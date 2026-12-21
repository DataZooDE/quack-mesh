#include "quack_mesh/expr_serializer.hpp"
#include "quack_mesh/mesh_exec.hpp"

#include "duckdb/common/enums/expression_type.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/planner/expression/bound_aggregate_expression.hpp"
#include "duckdb/planner/expression/bound_between_expression.hpp"
#include "duckdb/planner/expression/bound_case_expression.hpp"
#include "duckdb/planner/expression/bound_cast_expression.hpp"
#include "duckdb/planner/expression/bound_columnref_expression.hpp"
#include "duckdb/planner/expression/bound_comparison_expression.hpp"
#include "duckdb/planner/expression/bound_conjunction_expression.hpp"
#include "duckdb/planner/expression/bound_constant_expression.hpp"
#include "duckdb/planner/expression/bound_function_expression.hpp"
#include "duckdb/planner/expression/bound_operator_expression.hpp"

#include <cctype>

namespace duckdb {

namespace {

bool IsSafeSqlFunctionIdentifier(const string &name) {
	if (name.empty()) {
		return false;
	}
	// Reject DuckDB internal-only functions (e.g. __internal_compress_string_*, __internal_decompress_*)
	if (name.size() >= 2 && name[0] == '_' && name[1] == '_') {
		return false;
	}
	const unsigned char first = static_cast<unsigned char>(name[0]);
	if (!(std::isalpha(first) || first == '_')) {
		return false;
	}
	for (size_t i = 1; i < name.size(); ++i) {
		const unsigned char c = static_cast<unsigned char>(name[i]);
		if (!(std::isalnum(c) || c == '_')) {
			return false;
		}
	}
	return true;
}

bool IsVarcharBlobComparisonMismatch(LogicalTypeId lhs, LogicalTypeId rhs) {
	return (lhs == LogicalTypeId::VARCHAR && rhs == LogicalTypeId::BLOB) ||
	       (lhs == LogicalTypeId::BLOB && rhs == LogicalTypeId::VARCHAR);
}

} // namespace

bool ContainsAggregateStateType(const LogicalType &type) {
	if (type.IsAggregateState() || type.id() == LogicalTypeId::LEGACY_AGGREGATE_STATE) {
		return true;
	}
	switch (type.id()) {
	case LogicalTypeId::LIST:
		return ContainsAggregateStateType(ListType::GetChildType(type));
	case LogicalTypeId::ARRAY:
		return ContainsAggregateStateType(ArrayType::GetChildType(type));
	case LogicalTypeId::MAP:
		return ContainsAggregateStateType(MapType::KeyType(type)) ||
		       ContainsAggregateStateType(MapType::ValueType(type));
	case LogicalTypeId::STRUCT:
	case LogicalTypeId::TUPLE:
		for (const auto &child : StructType::GetChildTypes(type)) {
			if (ContainsAggregateStateType(child.second)) {
				return true;
			}
		}
		return false;
	case LogicalTypeId::UNION:
		for (idx_t i = 0; i < UnionType::GetMemberCount(type); ++i) {
			if (ContainsAggregateStateType(UnionType::GetMemberType(type, i))) {
				return true;
			}
		}
		return false;
	default:
		return false;
	}
}

bool ContainsAggregateState(const Expression &expr) {
	if (ContainsAggregateStateType(expr.GetReturnType())) {
		return true;
	}
	switch (expr.GetExpressionClass()) {
	case ExpressionClass::BOUND_AGGREGATE: {
		const auto &agg = expr.Cast<BoundAggregateExpression>();
		if (agg.StateExportMode() == AggregateStateExportMode::STATE_EXPORT) {
			return true;
		}
		if (agg.GetFilter() && ContainsAggregateState(*agg.GetFilter())) {
			return true;
		}
		for (const auto &c : agg.GetChildren()) {
			if (c && ContainsAggregateState(*c)) {
				return true;
			}
		}
		return false;
	}
	case ExpressionClass::BOUND_FUNCTION:
		for (const auto &c : expr.Cast<BoundFunctionExpression>().GetChildren()) {
			if (c && ContainsAggregateState(*c)) {
				return true;
			}
		}
		return false;
	case ExpressionClass::BOUND_CONJUNCTION:
		for (const auto &c : expr.Cast<BoundConjunctionExpression>().GetChildren()) {
			if (c && ContainsAggregateState(*c)) {
				return true;
			}
		}
		return false;
	case ExpressionClass::BOUND_OPERATOR:
		for (const auto &c : expr.Cast<BoundOperatorExpression>().GetChildren()) {
			if (c && ContainsAggregateState(*c)) {
				return true;
			}
		}
		return false;
	case ExpressionClass::BOUND_CASE: {
		const auto &ce = expr.Cast<BoundCaseExpression>();
		for (const auto &chk : ce.CaseChecks()) {
			if ((chk.when_expr && ContainsAggregateState(*chk.when_expr)) ||
			    (chk.then_expr && ContainsAggregateState(*chk.then_expr))) {
				return true;
			}
		}
		if (ce.ElseExpression() && ContainsAggregateState(*ce.ElseExpression())) {
			return true;
		}
		return false;
	}
	default:
		return false;
	}
}

bool IsVolatileExpression(const Expression &expr) {
	switch (expr.GetExpressionClass()) {
	case ExpressionClass::BOUND_FUNCTION: {
		const auto &fn = expr.Cast<BoundFunctionExpression>();
		if (fn.Function().GetStability() == FunctionStability::VOLATILE) {
			return true;
		}
		for (const auto &c : fn.GetChildren()) {
			if (c && IsVolatileExpression(*c)) {
				return true;
			}
		}
		return false;
	}
	case ExpressionClass::BOUND_AGGREGATE: {
		const auto &agg = expr.Cast<BoundAggregateExpression>();
		if (agg.IsVolatile()) {
			return true;
		}
		if (agg.GetFilter() && IsVolatileExpression(*agg.GetFilter())) {
			return true;
		}
		for (const auto &c : agg.GetChildren()) {
			if (c && IsVolatileExpression(*c)) {
				return true;
			}
		}
		return false;
	}
	case ExpressionClass::BOUND_CONJUNCTION: {
		for (const auto &c : expr.Cast<BoundConjunctionExpression>().GetChildren()) {
			if (c && IsVolatileExpression(*c)) {
				return true;
			}
		}
		return false;
	}
	case ExpressionClass::BOUND_OPERATOR: {
		for (const auto &c : expr.Cast<BoundOperatorExpression>().GetChildren()) {
			if (c && IsVolatileExpression(*c)) {
				return true;
			}
		}
		return false;
	}
	case ExpressionClass::BOUND_CASE: {
		const auto &ce = expr.Cast<BoundCaseExpression>();
		for (const auto &chk : ce.CaseChecks()) {
			if ((chk.when_expr && IsVolatileExpression(*chk.when_expr)) ||
			    (chk.then_expr && IsVolatileExpression(*chk.then_expr))) {
				return true;
			}
		}
		if (ce.ElseExpression() && IsVolatileExpression(*ce.ElseExpression())) {
			return true;
		}
		return false;
	}
	default:
		return expr.IsVolatile();
	}
}

bool TryDeparseBoundExpr(const Expression &expr, const BindingMap &bindings, string &sql_out) {
	if (ContainsAggregateStateType(expr.GetReturnType())) {
		return false;
	}
	switch (expr.GetExpressionClass()) {
	case ExpressionClass::BOUND_COLUMN_REF: {
		const auto &ref = expr.Cast<BoundColumnRefExpression>();
		auto it = bindings.find(ref.Binding());
		if (it == bindings.end() || ContainsAggregateStateType(it->second.type)) {
			return false;
		}
		sql_out = it->second.sql_name;
		return true;
	}
	case ExpressionClass::BOUND_CONSTANT: {
		const auto &c = expr.Cast<BoundConstantExpression>();
		sql_out = FormatMeshSqlLiteral(c.GetValue(), c.GetReturnType());
		return true;
	}
	case ExpressionClass::BOUND_CONJUNCTION: {
		const auto &conj = expr.Cast<BoundConjunctionExpression>();
		const auto &children = conj.GetChildren();
		if (children.empty()) {
			return false;
		}
		const string op = (expr.GetExpressionType() == ExpressionType::CONJUNCTION_AND) ? " AND " : " OR ";
		string out = "(";
		for (size_t i = 0; i < children.size(); ++i) {
			string part;
			if (!TryDeparseBoundExpr(*children[i], bindings, part)) {
				return false;
			}
			if (i > 0) {
				out += op;
			}
			out += part;
		}
		out += ")";
		sql_out = std::move(out);
		return true;
	}
	case ExpressionClass::BOUND_OPERATOR: {
		const auto &op = expr.Cast<BoundOperatorExpression>();
		const auto &children = op.GetChildren();
		const auto etype = expr.GetExpressionType();
		if (etype == ExpressionType::OPERATOR_IS_NULL && children.size() == 1) {
			string child_sql;
			if (!TryDeparseBoundExpr(*children[0], bindings, child_sql)) {
				return false;
			}
			sql_out = "(" + child_sql + " IS NULL)";
			return true;
		}
		if (etype == ExpressionType::OPERATOR_IS_NOT_NULL && children.size() == 1) {
			string child_sql;
			if (!TryDeparseBoundExpr(*children[0], bindings, child_sql)) {
				return false;
			}
			sql_out = "(" + child_sql + " IS NOT NULL)";
			return true;
		}
		if (etype == ExpressionType::OPERATOR_NOT && children.size() == 1) {
			string child_sql;
			if (!TryDeparseBoundExpr(*children[0], bindings, child_sql)) {
				return false;
			}
			sql_out = "(NOT " + child_sql + ")";
			return true;
		}
		if (etype == ExpressionType::OPERATOR_COALESCE && !children.empty()) {
			string out = "COALESCE(";
			for (size_t i = 0; i < children.size(); ++i) {
				string item;
				if (!TryDeparseBoundExpr(*children[i], bindings, item)) {
					return false;
				}
				if (i > 0) {
					out += ", ";
				}
				out += item;
			}
			out += ")";
			sql_out = std::move(out);
			return true;
		}
		if ((etype == ExpressionType::COMPARE_IN || etype == ExpressionType::COMPARE_NOT_IN) &&
		    children.size() >= 2) {
			const auto lhs_tid = children[0]->GetReturnType().id();
			string lhs;
			if (!TryDeparseBoundExpr(*children[0], bindings, lhs)) {
				return false;
			}
			string out = "(" + lhs + (etype == ExpressionType::COMPARE_NOT_IN ? " NOT IN (" : " IN (");
			for (size_t i = 1; i < children.size(); ++i) {
				if (IsVarcharBlobComparisonMismatch(lhs_tid, children[i]->GetReturnType().id())) {
					return false;
				}
				string item;
				if (!TryDeparseBoundExpr(*children[i], bindings, item)) {
					return false;
				}
				if (i > 1) {
					out += ", ";
				}
				out += item;
			}
			out += "))";
			sql_out = std::move(out);
			return true;
		}
		return false;
	}
	case ExpressionClass::BOUND_CASE: {
		const auto &ce = expr.Cast<BoundCaseExpression>();
		if (ce.CaseChecks().empty()) {
			return false;
		}
		string out = "(CASE";
		for (const auto &chk : ce.CaseChecks()) {
			string when_sql, then_sql;
			if (!chk.when_expr || !chk.then_expr || !TryDeparseBoundExpr(*chk.when_expr, bindings, when_sql) ||
			    !TryDeparseBoundExpr(*chk.then_expr, bindings, then_sql)) {
				return false;
			}
			out += " WHEN " + when_sql + " THEN " + then_sql;
		}
		if (ce.ElseExpression()) {
			string else_sql;
			if (!TryDeparseBoundExpr(*ce.ElseExpression(), bindings, else_sql)) {
				return false;
			}
			out += " ELSE " + else_sql;
		}
		out += " END)";
		sql_out = std::move(out);
		return true;
	}
	case ExpressionClass::BOUND_FUNCTION: {
		const auto &fn = expr.Cast<BoundFunctionExpression>();
		if (fn.Function().GetStability() == FunctionStability::VOLATILE) {
			return false;
		}
		if (BoundComparisonExpression::IsComparison(expr)) {
			const auto &left_expr = BoundComparisonExpression::Left(fn);
			const auto &right_expr = BoundComparisonExpression::Right(fn);
			if (IsVarcharBlobComparisonMismatch(left_expr.GetReturnType().id(), right_expr.GetReturnType().id())) {
				return false;
			}
			string lhs, rhs;
			if (!TryDeparseBoundExpr(left_expr, bindings, lhs) ||
			    !TryDeparseBoundExpr(right_expr, bindings, rhs)) {
				return false;
			}
			string cmp;
			switch (expr.GetExpressionType()) {
			case ExpressionType::COMPARE_EQUAL:
				cmp = " = ";
				break;
			case ExpressionType::COMPARE_NOTEQUAL:
				cmp = " <> ";
				break;
			case ExpressionType::COMPARE_LESSTHAN:
				cmp = " < ";
				break;
			case ExpressionType::COMPARE_LESSTHANOREQUALTO:
				cmp = " <= ";
				break;
			case ExpressionType::COMPARE_GREATERTHAN:
				cmp = " > ";
				break;
			case ExpressionType::COMPARE_GREATERTHANOREQUALTO:
				cmp = " >= ";
				break;
			case ExpressionType::COMPARE_DISTINCT_FROM:
				cmp = " IS DISTINCT FROM ";
				break;
			case ExpressionType::COMPARE_NOT_DISTINCT_FROM:
				cmp = " IS NOT DISTINCT FROM ";
				break;
			default:
				return false;
			}
			sql_out = "(" + lhs + cmp + rhs + ")";
			return true;
		}
		if (BoundCastExpression::IsCast(expr)) {
			string child_sql;
			if (!TryDeparseBoundExpr(BoundCastExpression::Child(fn), bindings, child_sql)) {
				return false;
			}
			if (BoundCastExpression::IsTryCast(fn)) {
				sql_out = "TRY_CAST(" + child_sql + " AS " + BoundCastExpression::TargetType(fn).ToString() + ")";
			} else {
				sql_out = "CAST(" + child_sql + " AS " + BoundCastExpression::TargetType(fn).ToString() + ")";
			}
			return true;
		}
		if (expr.GetExpressionType() == ExpressionType::COMPARE_BETWEEN ||
		    expr.GetExpressionType() == ExpressionType::COMPARE_NOT_BETWEEN) {
			const auto &input_expr = BoundBetweenExpression::Input(fn);
			const auto &lo_expr = BoundBetweenExpression::LowerBound(fn);
			const auto &hi_expr = BoundBetweenExpression::UpperBound(fn);
			const auto in_tid = input_expr.GetReturnType().id();
			if (IsVarcharBlobComparisonMismatch(in_tid, lo_expr.GetReturnType().id()) ||
			    IsVarcharBlobComparisonMismatch(in_tid, hi_expr.GetReturnType().id())) {
				return false;
			}
			string input_sql, lo_sql, hi_sql;
			if (!TryDeparseBoundExpr(input_expr, bindings, input_sql) ||
			    !TryDeparseBoundExpr(lo_expr, bindings, lo_sql) ||
			    !TryDeparseBoundExpr(hi_expr, bindings, hi_sql)) {
				return false;
			}
			string op_low = BoundBetweenExpression::LowerInclusive(fn) ? " >= " : " > ";
			string op_high = BoundBetweenExpression::UpperInclusive(fn) ? " <= " : " < ";
			string between_sql =
			    "((" + input_sql + op_low + lo_sql + ") AND (" + input_sql + op_high + hi_sql + "))";
			if (expr.GetExpressionType() == ExpressionType::COMPARE_NOT_BETWEEN) {
				between_sql = "(NOT " + between_sql + ")";
			}
			sql_out = std::move(between_sql);
			return true;
		}

		const string raw_name = fn.Function().GetName().GetIdentifierName();
		const string fname = StringUtil::Lower(raw_name);
		const auto &children = fn.GetChildren();
		if ((fname == "+" || fname == "-" || fname == "*" || fname == "/" || fname == "||" || fname == "%" ||
		     fname == "//") &&
		    children.size() == 2) {
			string lhs, rhs;
			if (!TryDeparseBoundExpr(*children[0], bindings, lhs) ||
			    !TryDeparseBoundExpr(*children[1], bindings, rhs)) {
				return false;
			}
			sql_out = "(" + lhs + " " + fname + " " + rhs + ")";
			return true;
		}
		if (fname == "-" && children.size() == 1) {
			string child_sql;
			if (!TryDeparseBoundExpr(*children[0], bindings, child_sql)) {
				return false;
			}
			sql_out = "(-" + child_sql + ")";
			return true;
		}
		if (fname == "~~" && children.size() == 2) {
			string lhs, rhs;
			if (!TryDeparseBoundExpr(*children[0], bindings, lhs) ||
			    !TryDeparseBoundExpr(*children[1], bindings, rhs)) {
				return false;
			}
			sql_out = "(" + lhs + " LIKE " + rhs + ")";
			return true;
		}
		if (fname == "!~~" && children.size() == 2) {
			string lhs, rhs;
			if (!TryDeparseBoundExpr(*children[0], bindings, lhs) ||
			    !TryDeparseBoundExpr(*children[1], bindings, rhs)) {
				return false;
			}
			sql_out = "(" + lhs + " NOT LIKE " + rhs + ")";
			return true;
		}
		if (fname == "~~*" && children.size() == 2) {
			string lhs, rhs;
			if (!TryDeparseBoundExpr(*children[0], bindings, lhs) ||
			    !TryDeparseBoundExpr(*children[1], bindings, rhs)) {
				return false;
			}
			sql_out = "(" + lhs + " ILIKE " + rhs + ")";
			return true;
		}
		if (fname == "!~~*" && children.size() == 2) {
			string lhs, rhs;
			if (!TryDeparseBoundExpr(*children[0], bindings, lhs) ||
			    !TryDeparseBoundExpr(*children[1], bindings, rhs)) {
				return false;
			}
			sql_out = "(" + lhs + " NOT ILIKE " + rhs + ")";
			return true;
		}
		if (fname == "mesh_semi_join_collect" || !IsSafeSqlFunctionIdentifier(raw_name)) {
			return false;
		}
		string out = raw_name + "(";
		for (size_t i = 0; i < children.size(); ++i) {
			string arg;
			if (!TryDeparseBoundExpr(*children[i], bindings, arg)) {
				return false;
			}
			if (i > 0) {
				out += ", ";
			}
			out += arg;
		}
		out += ")";
		sql_out = std::move(out);
		return true;
	}
	case ExpressionClass::BOUND_AGGREGATE: {
		const auto &agg = expr.Cast<BoundAggregateExpression>();
		if (agg.GetOrderBys() || agg.IsVolatile() ||
		    agg.StateExportMode() == AggregateStateExportMode::STATE_EXPORT || ContainsAggregateState(agg)) {
			return false;
		}
		string filter_sql;
		if (agg.GetFilter()) {
			if (!TryDeparseBoundExpr(*agg.GetFilter(), bindings, filter_sql)) {
				return false;
			}
		}
		const string raw_name = agg.Function().GetName().GetIdentifierName();
		const string fname = StringUtil::Lower(raw_name);
		const auto &children = agg.GetChildren();
		string base;
		if (fname == "count_star" && children.empty()) {
			base = "COUNT(*)";
		} else if (children.size() == 1) {
			const string emit_name = (fname == "sum_no_overflow") ? "SUM" : StringUtil::Upper(raw_name);
			if (!IsSafeSqlFunctionIdentifier(emit_name)) {
				return false;
			}
			string arg;
			if (!TryDeparseBoundExpr(*children[0], bindings, arg)) {
				return false;
			}
			const string dist = agg.IsDistinct() ? "DISTINCT " : "";
			base = emit_name + "(" + dist + arg + ")";
		} else {
			return false;
		}
		if (!filter_sql.empty()) {
			base += " FILTER (WHERE " + filter_sql + ")";
		}
		sql_out = std::move(base);
		return true;
	}
	default:
		return false;
	}
}

bool TrySerializeBoundExprToSql(const Expression &expr, const vector<ColumnIndex> &column_ids,
                                const vector<string> &table_columns, string &sql_out) {
	BindingMap bm;
	// Populate BindingMap for any BoundColumnRefExpression in expr
	auto populate = [&](auto &self, const Expression &e) -> void {
		if (e.GetExpressionClass() == ExpressionClass::BOUND_COLUMN_REF) {
			const auto &ref = e.Cast<BoundColumnRefExpression>();
			const auto col_idx = ref.Binding().column_index;
			if (col_idx < column_ids.size()) {
				const auto primary = column_ids[col_idx].GetPrimaryIndex();
				if (primary == COLUMN_IDENTIFIER_ROW_ID) {
					bm[ref.Binding()] = {"rowid", LogicalType::ROW_TYPE};
				} else if (primary < table_columns.size()) {
					bm[ref.Binding()] = {QuoteMeshSqlIdentifier(table_columns[primary]), ref.GetReturnType()};
				}
			}
			return;
		}
		switch (e.GetExpressionClass()) {
		case ExpressionClass::BOUND_CONJUNCTION:
			for (const auto &c : e.Cast<BoundConjunctionExpression>().GetChildren()) {
				if (c) {
					self(self, *c);
				}
			}
			break;
		case ExpressionClass::BOUND_OPERATOR:
			for (const auto &c : e.Cast<BoundOperatorExpression>().GetChildren()) {
				if (c) {
					self(self, *c);
				}
			}
			break;
		case ExpressionClass::BOUND_CASE: {
			const auto &ce = e.Cast<BoundCaseExpression>();
			for (const auto &chk : ce.CaseChecks()) {
				if (chk.when_expr) {
					self(self, *chk.when_expr);
				}
				if (chk.then_expr) {
					self(self, *chk.then_expr);
				}
			}
			if (ce.ElseExpression()) {
				self(self, *ce.ElseExpression());
			}
			break;
		}
		case ExpressionClass::BOUND_FUNCTION:
			for (const auto &c : e.Cast<BoundFunctionExpression>().GetChildren()) {
				if (c) {
					self(self, *c);
				}
			}
			break;
		case ExpressionClass::BOUND_AGGREGATE: {
			const auto &agg = e.Cast<BoundAggregateExpression>();
			if (agg.GetFilter()) {
				self(self, *agg.GetFilter());
			}
			for (const auto &c : agg.GetChildren()) {
				if (c) {
					self(self, *c);
				}
			}
			break;
		}
		default:
			break;
		}
	};
	populate(populate, expr);
	return TryDeparseBoundExpr(expr, bm, sql_out);
}

} // namespace duckdb
