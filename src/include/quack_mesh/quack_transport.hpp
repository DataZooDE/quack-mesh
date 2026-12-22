#pragma once

#include "duckdb/common/string.hpp"

namespace duckdb {

/// Builds `FROM quack_query('<uri>', '<inner_sql>', disable_ssl=..., [token=...])`.
string BuildQuackQueryCall(const string &uri, const string &inner_sql, bool disable_ssl, const string &token = "");

/// Builds `FROM quack_query_by_name('<catalog>', '<inner_sql>', use_transaction=false, refresh_catalog=false)`.
string BuildQuackQueryByNameCall(const string &catalog_name, const string &inner_sql);

/// Redacts bearer tokens (`token='...'` / `TOKEN '...'`) and JWTs from error strings before storing in trace/status tables.
string SanitizeMeshError(const string &err);

/// Positive transport-error classifier (MED-01): returns true ONLY for transient link/network/relay errors
/// eligible for link-suspect marking and reroute-once; deterministic SQL/auth/schema errors return false.
bool IsRetryableMeshTransportError(const string &err_msg);

} // namespace duckdb
