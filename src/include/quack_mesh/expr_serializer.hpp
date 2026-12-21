#pragma once

#include "duckdb/common/column_index.hpp"
#include "duckdb/common/string.hpp"
#include "duckdb/common/types.hpp"
#include "duckdb/planner/column_binding_map.hpp"
#include "duckdb/planner/expression.hpp"

namespace duckdb {

struct BindingSqlInfo {
	string sql_name;
	LogicalType type;
};

using BindingMap = column_binding_map_t<BindingSqlInfo>;

/// Returns true if `expr` contains any VOLATILE scalar or aggregate function (e.g., random(), uuid()).
bool IsVolatileExpression(const Expression &expr);

/// Returns true if `type` is an internal DuckDB aggregate state type (or contains one nested).
bool ContainsAggregateStateType(const LogicalType &type);

/// Returns true if `expr` (or any child expression) has an aggregate state type or exports aggregate state.
bool ContainsAggregateState(const Expression &expr);

/// Shared bound-expression -> SQL deparser using a ColumnBinding -> SQL identifier map.
bool TryDeparseBoundExpr(const Expression &expr, const BindingMap &bindings, string &sql_out);

/// Convenience adapter for LogicalGet complex filter pushdown (`column_ids` + `table_columns`).
bool TrySerializeBoundExprToSql(const Expression &expr, const vector<ColumnIndex> &column_ids,
                                const vector<string> &table_columns, string &sql_out);

} // namespace duckdb
