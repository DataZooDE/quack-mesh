#include <catch2/catch_test_macros.hpp>
#include "mesh_version.hpp"

TEST_CASE("quack_mesh reports a non-empty version string", "[smoke]") {
	REQUIRE_FALSE(quack_mesh::MeshVersion().empty());
}
