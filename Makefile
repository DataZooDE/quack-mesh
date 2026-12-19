PROJ_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))

EXT_NAME=quack_mesh
EXT_CONFIG=${PROJ_DIR}extension_config.cmake

OVERRIDE_GIT_DESCRIBE ?= $(shell git -C $(PROJ_DIR)duckdb describe --tags --exact-match 2>/dev/null)

include extension-ci-tools/makefiles/duckdb_extension.Makefile

.PHONY: unit_test
unit_test: release
	@if [ ! -x build/release/test/quack_mesh_unit_tests ]; then \
		echo "build/release/test/quack_mesh_unit_tests not found"; \
		exit 1; \
	fi
	./build/release/test/quack_mesh_unit_tests --reporter console::out=-

.PHONY: e2e
e2e: release
	@if [ ! -d test/e2e ]; then \
		echo "test/e2e not yet populated"; \
		exit 1; \
	fi
	uv run --no-project --with pytest --with 'duckdb>=2.0' pytest test/e2e -v
