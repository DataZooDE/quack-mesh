#pragma once

#include "duckdb/main/extension/extension_loader.hpp"

namespace duckdb {

void RegisterMeshSecrets(ExtensionLoader &loader);
void RegisterMeshControlFunctions(ExtensionLoader &loader);

} // namespace duckdb
