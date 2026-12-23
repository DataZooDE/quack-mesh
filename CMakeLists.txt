cmake_minimum_required(VERSION 3.16)

set(TARGET_NAME quack_mesh)

find_package(OpenSSL REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)

set(EXTENSION_NAME ${TARGET_NAME}_extension)
set(LOADABLE_EXTENSION_NAME ${TARGET_NAME}_loadable_extension)

project(${TARGET_NAME})

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include_directories(BEFORE "${CMAKE_CURRENT_LIST_DIR}/src/include")

# Pure-logic C++17 sources (no DuckDB headers) compiled into both the extension
# and the fast Catch2 unit-test binary.
set(PURE_SOURCES
    src/mesh_version.cpp
    src/core/crypto_ed25519.cpp
    src/core/envelope.cpp
    src/core/invite_token.cpp
    src/core/lsdb.cpp
    src/core/router.cpp
    src/core/bloom.cpp
    src/core/cost_model.cpp
    src/core/sql_deparser.cpp
    src/core/fragment_planner.cpp
    src/core/auth_bridge_core.cpp
    src/core/dns_naming.cpp
    src/core/dns_resolver.cpp
    src/core/mdns_sd.cpp
    src/core/tunnel_spec.cpp
    src/core/reconcile_plan.cpp
)

# DuckDB-integrated extension sources.
set(EXTENSION_SOURCES
    ${PURE_SOURCES}
    src/control/sql_state_store.cpp
    src/control/gossip_agent.cpp
    src/control/tunnel_bridge.cpp
    src/control/viz_bridge.cpp
    src/control/control_functions.cpp
    src/exec/mesh_exec.cpp
    src/exec/mesh_catalog_digest.cpp
    src/exec/quack_transport.cpp
    src/exec/transport_pool.cpp
    src/auth/mesh_auth_bridge.cpp
    src/planner/expr_serializer.cpp
    src/planner/mesh_optimizer.cpp
    src/planner/mesh_pre_bind.cpp
    src/storage/mesh_storage.cpp
    src/quack_mesh_extension.cpp
)

build_static_extension(${TARGET_NAME} ${EXTENSION_SOURCES})
build_loadable_extension(${TARGET_NAME} " " ${EXTENSION_SOURCES})

target_compile_features(${EXTENSION_NAME} PRIVATE cxx_std_17)
target_compile_features(${LOADABLE_EXTENSION_NAME} PRIVATE cxx_std_17)

target_link_libraries(${EXTENSION_NAME} OpenSSL::Crypto nlohmann_json::nlohmann_json)
target_link_libraries(${LOADABLE_EXTENSION_NAME} OpenSSL::Crypto nlohmann_json::nlohmann_json)
if(WIN32)
    target_link_libraries(${EXTENSION_NAME} ws2_32 iphlpapi shell32)
    target_link_libraries(${LOADABLE_EXTENSION_NAME} ws2_32 iphlpapi shell32)
endif()

install(
    TARGETS ${EXTENSION_NAME}
    EXPORT "${DUCKDB_EXPORT_SET}"
    LIBRARY DESTINATION "${INSTALL_LIB_DIR}"
    ARCHIVE DESTINATION "${INSTALL_LIB_DIR}"
)

# Pure-logic Catch2 unit tests (fast red/green TDD loop).
option(QUACK_MESH_BUILD_TESTS "Build quack_mesh Catch2 tests" ON)
if(QUACK_MESH_BUILD_TESTS)
    find_package(Catch2 3 CONFIG QUIET)
    if(Catch2_FOUND)
        add_executable(quack_mesh_unit_tests
            ${PURE_SOURCES}
            test/unit/test_smoke.cpp
            test/unit/test_crypto.cpp
            test/unit/test_envelope.cpp
            test/unit/test_invite_token.cpp
            test/unit/test_lsdb.cpp
            test/unit/test_router.cpp
            test/unit/test_bloom.cpp
            test/unit/test_cost_model.cpp
            test/unit/test_sql_deparser.cpp
            test/unit/test_fragment_planner.cpp
            test/unit/test_auth_bridge_core.cpp
            test/unit/test_dns_naming.cpp
            test/unit/test_dns_resolver.cpp
            test/unit/test_mdns_sd.cpp
            test/unit/test_tunnel_spec.cpp
            test/unit/test_reconcile_plan.cpp
            test/unit/test_transport_pool.cpp
        )
        target_include_directories(quack_mesh_unit_tests PRIVATE "${CMAKE_CURRENT_LIST_DIR}/src/include")
        target_compile_features(quack_mesh_unit_tests PRIVATE cxx_std_17)
        target_link_libraries(quack_mesh_unit_tests PRIVATE Catch2::Catch2WithMain OpenSSL::Crypto nlohmann_json::nlohmann_json)
        if(WIN32)
            target_link_libraries(quack_mesh_unit_tests PRIVATE ws2_32 iphlpapi shell32)
        endif()
        set_target_properties(quack_mesh_unit_tests PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/test"
        )

        if(EXISTS "${CMAKE_CURRENT_LIST_DIR}/duckdb/extension/core_functions/include/core_functions_extension.hpp")
            add_executable(quack_mesh_host_tests
                test/host/test_mesh_host.cpp
                test/unit/test_transport_pool.cpp
            )
            target_compile_definitions(quack_mesh_host_tests PRIVATE QUACK_MESH_WITH_DUCKDB_POOL_TESTS)
            target_include_directories(quack_mesh_host_tests PRIVATE
                "${CMAKE_CURRENT_LIST_DIR}/src/include"
                "${CMAKE_CURRENT_LIST_DIR}/duckdb/extension/core_functions/include"
            )
            target_compile_features(quack_mesh_host_tests PRIVATE cxx_std_17)
            target_link_libraries(quack_mesh_host_tests PRIVATE ${EXTENSION_NAME} core_functions_extension duckdb_static Catch2::Catch2WithMain OpenSSL::Crypto nlohmann_json::nlohmann_json)
            set_target_properties(quack_mesh_host_tests PROPERTIES
                RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/test"
            )
        endif()
    endif()
endif()
