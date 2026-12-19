#pragma once

#include "duckdb/main/extension/extension_loader.hpp"

#include <string>
#include <vector>

namespace duckdb {

class SQLStatement;

//! Collects unique non-empty catalog names referenced by BaseTableRefs anywhere in the statement AST
//! (SELECT, JOIN, CTE, subqueries, UNION/SET_OPERATION, INSERT, UPDATE, DELETE, MERGE, CTAS, CREATE VIEW,
//! COPY, EXPLAIN, PREPARE). Never throws on unexpected internal node types.
std::vector<std::string> CollectReferencedCatalogNames(const SQLStatement &statement);

//! Registers the flat-DNS PlannerExtension::pre_bind_function and Step 0 spike option.
void RegisterMeshPreBind(ExtensionLoader &loader);

} // namespace duckdb
