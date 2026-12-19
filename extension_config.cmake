# Enforce C++17 across DuckDB and quack_mesh so all TUs agree on the C++ ABI.
set(CMAKE_CXX_STANDARD 17 CACHE STRING "C++ standard to enforce" FORCE)
set(CMAKE_CXX_STANDARD_REQUIRED ON CACHE BOOL "" FORCE)

duckdb_extension_load(quack_mesh
    SOURCE_DIR ${CMAKE_CURRENT_LIST_DIR}
)
