#define DUCKDB_EXTENSION_MAIN

#include "quack_mesh_extension.hpp"
#include "mesh_version.hpp"
#include "quack_mesh/control_functions.hpp"
#include "quack_mesh/viz_bridge.hpp"
#include "quack_mesh/mesh_exec.hpp"
#include "quack_mesh/mesh_optimizer.hpp"
#include "quack_mesh/mesh_pre_bind.hpp"
#include "quack_mesh/mesh_storage.hpp"
#include "duckdb.hpp"
#include "duckdb/function/scalar_function.hpp"

namespace duckdb {

static void QuackMeshVersionFun(DataChunk &args, ExpressionState &state, Vector &result) {
	result.SetVectorType(VectorType::CONSTANT_VECTOR);
	auto val = Value(quack_mesh::MeshVersion());
	result.SetValue(0, val);
}

static void LoadInternal(ExtensionLoader &loader) {
	loader.SetDescription("Multi-hop peer-to-peer mesh for DuckDB over the Quack protocol "
	                      "with federated joins and Tailscale-style pairing.");
	auto fn = ScalarFunction("quack_mesh_version", {}, LogicalType::VARCHAR, QuackMeshVersionFun);
	loader.RegisterFunction(fn);

	RegisterMeshSecrets(loader);
	RegisterMeshStorage(loader);
	RegisterMeshControlFunctions(loader);
	RegisterMeshVizFunctions(loader);
	RegisterMeshExecFunctions(loader);
	RegisterMeshOptimizer(loader);
	RegisterMeshPreBind(loader);
}

void QuackMeshExtension::Load(ExtensionLoader &loader) {
	LoadInternal(loader);
}

std::string QuackMeshExtension::Name() {
	return "quack_mesh";
}

std::string QuackMeshExtension::Version() const {
	return quack_mesh::MeshVersion();
}

} // namespace duckdb

extern "C" {
DUCKDB_CPP_EXTENSION_ENTRY(quack_mesh, loader) {
	duckdb::LoadInternal(loader);
}
}
