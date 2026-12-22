#include "quack_mesh/quack_transport.hpp"
#include "quack_mesh/mesh_state.hpp"

#include "duckdb/common/string_util.hpp"

namespace duckdb {

string BuildQuackQueryCall(const string &uri, const string &inner_sql, bool disable_ssl, const string &token) {
	string q = StringUtil::Format("FROM quack_query(%s, %s, disable_ssl=%s", SqlQuote(uri), SqlQuote(inner_sql),
	                              disable_ssl ? "true" : "false");
	if (!token.empty()) {
		q += ", token=" + SqlQuote(token);
	}
	q += ")";
	return q;
}

string BuildQuackQueryByNameCall(const string &catalog_name, const string &inner_sql) {
	return StringUtil::Format("FROM quack_query_by_name(%s, %s, use_transaction=false, refresh_catalog=false)",
	                          SqlQuote(catalog_name), SqlQuote(inner_sql));
}

string SanitizeMeshError(const string &err) {
	string out = err;
	auto redact_prefix = [&](const string &prefix) {
		size_t pos = 0;
		while ((pos = out.find(prefix, pos)) != string::npos) {
			size_t start = pos + prefix.size();
			if (start < out.size() && out[start] == '\'') {
				size_t end = start + 1;
				while (end < out.size()) {
					if (out[end] == '\'' && (end + 1 >= out.size() || out[end + 1] != '\'')) {
						break;
					}
					if (out[end] == '\'') {
						end += 2;
					} else {
						++end;
					}
				}
				if (end < out.size()) {
					out.replace(start, end - start + 1, "'<redacted>'");
					pos = start + 12;
					continue;
				}
			}
			pos = start;
		}
	};
	redact_prefix("token=");
	redact_prefix("TOKEN ");
	return out;
}

bool IsRetryableMeshTransportError(const string &err_msg) {
	if (err_msg.find("MESH_SCHEMA_CHANGED") != string::npos || err_msg.find("MESH_REVOKED") != string::npos ||
	    err_msg.find("MESH_AUTHZ_DENIED") != string::npos || err_msg.find("MESH_AUTHN_FAILED") != string::npos ||
	    err_msg.find("MESH_WRITE_DENIED") != string::npos || err_msg.find("MESH_BAD_SIGNATURE") != string::npos ||
	    err_msg.find("MESH_WRITE_ERROR") != string::npos || err_msg.find("MESH_STREAM_ABORTED") != string::npos ||
	    err_msg.find("MESH_QUERY_ERROR") != string::npos || err_msg.find("MESH_MALFORMED") != string::npos ||
	    err_msg.find("MESH_MISROUTED") != string::npos || err_msg.find("MESH_LOOP") != string::npos ||
	    err_msg.find("MESH_TTL_EXCEEDED") != string::npos ||
	    err_msg.find("Transferred a partial file") != string::npos ||
	    err_msg.find("Constraint Error") != string::npos) {
		return false;
	}
	return err_msg.find("MESH_LINK_DOWN") != string::npos || err_msg.find("MESH_NO_LINK") != string::npos ||
	       err_msg.find("MESH_DEADLINE") != string::npos || err_msg.find("IO Error") != string::npos ||
	       err_msg.find("Could not connect") != string::npos || err_msg.find("Connection refused") != string::npos ||
	       err_msg.find("Connection reset") != string::npos || err_msg.find("Broken pipe") != string::npos ||
	       err_msg.find("Empty reply") != string::npos || err_msg.find("Invalid connection id") != string::npos ||
	       err_msg.find("superseded by a new query") != string::npos || err_msg.find("timed out") != string::npos ||
	       err_msg.find("Timeout") != string::npos;
}

} // namespace duckdb
