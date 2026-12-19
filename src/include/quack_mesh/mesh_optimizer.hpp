#pragma once

#include "duckdb/main/extension/extension_loader.hpp"

namespace duckdb {

/// Registers the M3 federated fragment planner OptimizerExtension and `mesh_semi_join_collect` helper.
void RegisterMeshOptimizer(ExtensionLoader &loader);

} // namespace duckdb
