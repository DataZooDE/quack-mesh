#include "mesh_version.hpp"

#ifndef EXT_VERSION_QUACK_MESH
#define QUACK_MESH_VERSION_STRING "0.1.0-dev"
#else
#define QUACK_MESH_VERSION_STRING EXT_VERSION_QUACK_MESH
#endif

namespace quack_mesh {

std::string MeshVersion() {
	return QUACK_MESH_VERSION_STRING;
}

} // namespace quack_mesh
