PROJ_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))

EXT_NAME=quack_mesh
EXT_CONFIG=${PROJ_DIR}extension_config.cmake

VCPKG_TOOLCHAIN_PATH ?= $(if $(VCPKG_ROOT),$(VCPKG_ROOT)/scripts/buildsystems/vcpkg.cmake,)
ifeq ($(filter wasm_%,$(MAKECMDGOALS)),)
GEN ?= $(if $(shell command -v ninja 2>/dev/null),ninja,)
endif
OVERRIDE_GIT_DESCRIBE ?= $(shell git -C $(PROJ_DIR)duckdb describe --tags --exact-match 2>/dev/null)

include extension-ci-tools/makefiles/duckdb_extension.Makefile

.PHONY: unit_test
unit_test: release
	@if [ ! -x build/release/test/quack_mesh_unit_tests ]; then \
		echo "build/release/test/quack_mesh_unit_tests not found"; \
		exit 1; \
	fi
	./build/release/test/quack_mesh_unit_tests --reporter console::out=-
	@if [ ! -x build/release/test/quack_mesh_host_tests ]; then \
		echo "build/release/test/quack_mesh_host_tests not found"; \
		exit 1; \
	fi
	./build/release/test/quack_mesh_host_tests --reporter console::out=-

.PHONY: e2e
e2e: release
	@if [ ! -d test/e2e ]; then \
		echo "test/e2e not yet populated"; \
		exit 1; \
	fi
	uv run --no-project --with pytest --with 'duckdb>=2.0' pytest test/e2e -v

.PHONY: examples
examples: release
	./scripts/run_examples.sh

.PHONY: check_docs
check_docs: release
	python3 scripts/check_doc_snippets.py
