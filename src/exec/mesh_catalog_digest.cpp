#include "quack_mesh/mesh_exec.hpp"
#include "quack_mesh/crypto_ed25519.hpp"
#include "quack_mesh/mesh_host.hpp"
#include "quack_mesh/mesh_state.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/schema_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/view_catalog_entry.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/prepared_statement.hpp"
#include "duckdb/parser/constraints/not_null_constraint.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/query_node/select_node.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/parser/tableref/basetableref.hpp"
#include "duckdb/storage/data_table.hpp"
#include "duckdb/storage/statistics/base_statistics.hpp"
#include "duckdb/storage/statistics/numeric_stats.hpp"
#include "duckdb/storage/statistics/string_stats.hpp"

#include <nlohmann/json.hpp>

#include <array>
#include <cmath>
#include <map>
#include <unordered_set>
#include <vector>

namespace duckdb {

namespace {

using Json = nlohmann::json;

string HexEncode(const uint8_t *data, size_t size) {
	static constexpr char kHex[] = "0123456789abcdef";
	string out;
	out.reserve(size * 2);
	for (size_t i = 0; i < size; ++i) {
		out.push_back(kHex[(data[i] >> 4) & 0x0F]);
		out.push_back(kHex[data[i] & 0x0F]);
	}
	return out;
}

} // namespace

string ComputeTableSchemaHash(const string &schema_name, const string &table_name,
                              const vector<std::pair<string, string>> &columns) {
	string canonical = schema_name + "." + table_name + ":";
	for (size_t i = 0; i < columns.size(); ++i) {
		if (i > 0) {
			canonical.push_back(';');
		}
		canonical += columns[i].first + "=" + columns[i].second;
	}
	std::array<uint8_t, quack_mesh::kSha256DigestBytes> digest{};
	quack_mesh::Sha256(reinterpret_cast<const uint8_t *>(canonical.data()), canonical.size(), digest);
	return HexEncode(digest.data(), digest.size());
}

bool IsInternalMeshSchema(const string &schema_name) {
	const string lower = StringUtil::Lower(schema_name);
	return lower == "_quack_mesh" || lower == "mesh_tmp" || lower == "information_schema" || lower == "pg_catalog";
}

namespace {

struct CatalogComputeResult {
	string digest;
	string json;
};

/// Requires an open transaction on `conn`.
CatalogComputeResult ComputeCatalogInternal(Connection &conn, MeshInstanceState &state,
                                            bool allow_prepare_unbound_views, bool build_json) {
	struct ColMeta {
		string name;
		string type;
		string default_expr;
		bool not_null = false;
	};
	struct TableEntryMeta {
		string table_type;
		vector<ColMeta> columns;
	};
	std::map<string, std::map<string, TableEntryMeta>> schemas;
	vector<std::pair<string, string>> views_to_prepare;

	string state_catalog;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state_catalog = state.state_catalog;
	}
	if (state_catalog.empty()) {
		return {};
	}

	auto &local_cat = Catalog::GetCatalog(*conn.context, Identifier(state_catalog));
	local_cat.ScanSchemas(*conn.context, [&](SchemaCatalogEntry &schema_entry) {
		const string sname = schema_entry.name.GetIdentifierName();
		if (IsInternalMeshSchema(sname)) {
			return;
		}
		schema_entry.Scan(*conn.context, CatalogType::TABLE_ENTRY, [&](CatalogEntry &entry) {
			if (entry.internal) {
				return;
			}
			if (entry.type == CatalogType::VIEW_ENTRY) {
				auto &view = entry.Cast<ViewCatalogEntry>();
				auto col_info = view.GetColumnInfo();
				if (col_info && !col_info->names.empty() && col_info->names.size() == col_info->types.size()) {
					auto &meta = schemas[sname][view.name.GetIdentifierName()];
					meta.table_type = "VIEW";
					for (size_t i = 0; i < col_info->names.size(); ++i) {
						ColMeta cm;
						cm.name = col_info->names[i].GetIdentifierName();
						cm.type = col_info->types[i].ToString();
						meta.columns.push_back(std::move(cm));
					}
				} else if (allow_prepare_unbound_views) {
					views_to_prepare.emplace_back(sname, view.name.GetIdentifierName());
				}
				return;
			}
			if (entry.type != CatalogType::TABLE_ENTRY) {
				return;
			}
			auto &tbl = entry.Cast<TableCatalogEntry>();
			auto &meta = schemas[sname][tbl.name.GetIdentifierName()];
			meta.table_type = "BASE TABLE";
			std::unordered_set<idx_t> not_null_logical_cols;
			for (const auto &constraint : tbl.GetConstraints()) {
				if (constraint && constraint->type == ConstraintType::NOT_NULL) {
					auto &nn = constraint->Cast<NotNullConstraint>();
					not_null_logical_cols.insert(nn.index.index);
				}
			}
			for (const auto &col : tbl.GetColumns().Physical()) {
				ColMeta cm;
				cm.name = col.Name().GetIdentifierName();
				cm.type = col.Type().ToString();
				if (col.HasDefaultValue()) {
					cm.default_expr = col.DefaultValue().ToString();
				}
				cm.not_null = not_null_logical_cols.count(col.Logical().index) > 0;
				meta.columns.push_back(std::move(cm));
			}
		});
	});
	for (const auto &vp : views_to_prepare) {
		const string q = "SELECT * FROM " + QuoteMeshSqlIdentifier(state_catalog) + "." +
		                 QuoteMeshSqlIdentifier(vp.first) + "." + QuoteMeshSqlIdentifier(vp.second) + " LIMIT 0";
		auto prep = conn.Prepare(q);
		if (prep->HasError()) {
			continue;
		}
		auto &meta = schemas[vp.first][vp.second];
		meta.table_type = "VIEW";
		const auto &vnames = prep->GetNames();
		const auto &vtypes = prep->GetTypes();
		for (size_t i = 0; i < vnames.size() && i < vtypes.size(); ++i) {
			ColMeta cm;
			cm.name = vnames[i].GetIdentifierName();
			cm.type = vtypes[i].ToString();
			meta.columns.push_back(std::move(cm));
		}
	}

	Json schemas_json = Json::object();
	string digest_input;
	for (const auto &sp : schemas) {
		Json tables_json = Json::object();
		for (const auto &tp : sp.second) {
			vector<std::pair<string, string>> name_types;
			name_types.reserve(tp.second.columns.size());
			for (const auto &cp : tp.second.columns) {
				name_types.emplace_back(cp.name, cp.type);
			}
			const string shash = ComputeTableSchemaHash(sp.first, tp.first, name_types);
			digest_input += sp.first + "." + tp.first + "=" + shash;
			for (const auto &cp : tp.second.columns) {
				if (!cp.default_expr.empty() || cp.not_null) {
					digest_input += ";" + cp.name + ":nn=" + (cp.not_null ? "1" : "0") + ":def=" + cp.default_expr;
				}
			}
			digest_input += "\n";

			if (build_json) {
				Json tbl = Json::object();
				tbl["table_type"] = tp.second.table_type;
				tbl["schema_hash"] = shash;
				Json cols = Json::array();
				for (const auto &cp : tp.second.columns) {
					Json c = Json::object();
					c["name"] = cp.name;
					c["type"] = cp.type;
					if (!cp.default_expr.empty()) {
						c["default_expr"] = cp.default_expr;
					}
					if (cp.not_null) {
						c["not_null"] = true;
					}
					cols.push_back(std::move(c));
				}
				tbl["columns"] = std::move(cols);
				tables_json[tp.first] = std::move(tbl);
			}
		}
		if (build_json) {
			schemas_json[sp.first] = std::move(tables_json);
		}
	}
	std::array<uint8_t, quack_mesh::kSha256DigestBytes> cat_digest{};
	quack_mesh::Sha256(reinterpret_cast<const uint8_t *>(digest_input.data()), digest_input.size(), cat_digest);
	CatalogComputeResult out;
	out.digest = HexEncode(cat_digest.data(), cat_digest.size());
	if (build_json) {
		Json root = Json::object();
		root["catalog_digest"] = out.digest;
		root["schemas"] = std::move(schemas_json);
		out.json = root.dump();
	}
	return out;
}

} // namespace

string ComputeCatalogJson(Connection &conn, MeshInstanceState &state) {
	return ComputeCatalogInternal(conn, state, /*allow_prepare_unbound_views=*/true, /*build_json=*/true).json;
}

string ComputeCatalogJsonAndDigest(DatabaseInstance &db, MeshInstanceState &state) {
	Connection conn(db);
	InvokeMeshHostConnectionMarker(state, conn);
	conn.BeginTransaction(); // read-only: ends with the connection
	return ComputeCatalogJson(conn, state);
}

string ComputeLocalCatalogDigest(DatabaseInstance &db, MeshInstanceState &state) {
	Connection conn(db);
	InvokeMeshHostConnectionMarker(state, conn);
	conn.BeginTransaction(); // read-only: ends with the connection
	return ComputeCatalogInternal(conn, state, /*allow_prepare_unbound_views=*/false, /*build_json=*/false).digest;
}

void VerifySchemaHash(Connection &conn, MeshInstanceState &state, const string &schema_hash_spec,
                      bool allow_view_prepare) {
	Json spec = Json::parse(schema_hash_spec, nullptr, false);
	if (spec.is_discarded() || !spec.is_object()) {
		throw InvalidInputException("MESH_SCHEMA_CHANGED: invalid schema_hash specification");
	}
	string state_catalog;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state_catalog = state.state_catalog;
	}
	for (auto it = spec.begin(); it != spec.end(); ++it) {
		if (!it.value().is_string()) {
			throw InvalidInputException("MESH_SCHEMA_CHANGED: malformed schema_hash value");
		}
		const string &qualified = it.key();
		const auto dot_pos = qualified.find('.');
		if (dot_pos == string::npos) {
			throw InvalidInputException("MESH_SCHEMA_CHANGED: invalid qualified table '%s'", qualified);
		}
		const string sname = qualified.substr(0, dot_pos);
		const string tname = qualified.substr(dot_pos + 1);
		const string expected = it.value().get<string>();

		vector<std::pair<string, string>> cols;
		bool is_view = false;
		conn.context->RunFunctionInTransaction([&]() {
			auto entry = Catalog::GetCatalog(*conn.context, Identifier(state_catalog))
			                 .GetEntry(*conn.context, CatalogType::TABLE_ENTRY, Identifier(sname), Identifier(tname),
			                           OnEntryNotFound::RETURN_NULL);
			if (!entry || entry->internal || IsInternalMeshSchema(sname)) {
				return;
			}
			if (entry->type == CatalogType::VIEW_ENTRY) {
				if (!allow_view_prepare) {
					auto &view = entry->Cast<ViewCatalogEntry>();
					auto col_info = view.GetColumnInfo();
					if (col_info && !col_info->names.empty() && col_info->names.size() == col_info->types.size()) {
						for (size_t i = 0; i < col_info->names.size(); ++i) {
							cols.emplace_back(col_info->names[i].GetIdentifierName(), col_info->types[i].ToString());
						}
					} else {
						throw InvalidInputException(
						    "MESH_SCHEMA_CHANGED: view '%s.%s' has no cached column info on '%s'", sname, tname,
						    state.node_id);
					}
				} else {
					is_view = true;
				}
			} else if (entry->type == CatalogType::TABLE_ENTRY) {
				for (const auto &col : entry->Cast<TableCatalogEntry>().GetColumns().Physical()) {
					cols.emplace_back(col.Name().GetIdentifierName(), col.Type().ToString());
				}
			}
		});
		if (is_view) {
			const string q = "SELECT * FROM " + QuoteMeshSqlIdentifier(state_catalog) + "." +
			                 QuoteMeshSqlIdentifier(sname) + "." + QuoteMeshSqlIdentifier(tname) + " LIMIT 0";
			auto prep = conn.Prepare(q);
			if (!prep->HasError()) {
				const auto &vnames = prep->GetNames();
				const auto &vtypes = prep->GetTypes();
				for (size_t i = 0; i < vnames.size() && i < vtypes.size(); ++i) {
					cols.emplace_back(vnames[i], vtypes[i].ToString());
				}
			}
		}
		if (cols.empty()) {
			throw InvalidInputException("MESH_SCHEMA_CHANGED: table '%s.%s' no longer exists on '%s'", sname, tname,
			                            state.node_id);
		}
		const string live_hash = ComputeTableSchemaHash(sname, tname, cols);
		if (live_hash != expected) {
			throw InvalidInputException("MESH_SCHEMA_CHANGED: schema mismatch for '%s.%s' on '%s' (expected %s, got %s)",
			                            sname, tname, state.node_id, expected, live_hash);
		}
	}
}

void VerifySchemaHashNoPrepare(Connection &conn, MeshInstanceState &state, const string &sql,
                               const string &schema_hash_spec, const vector<string> &result_names,
                               const vector<LogicalType> &result_types) {
	Json spec = Json::parse(schema_hash_spec, nullptr, false);
	if (spec.is_discarded() || !spec.is_object()) {
		throw InvalidInputException("MESH_SCHEMA_CHANGED: invalid schema_hash specification");
	}
	string state_catalog;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state_catalog = state.state_catalog;
	}
	// Detect direct `SELECT * FROM <single_table_or_view>` so views are validated against the actual
	// live Submit() result schema rather than potentially stale ViewCatalogEntry::GetColumnInfo().
	string direct_schema;
	string direct_name;
	try {
		Parser parser(Parser::GetBuiltinParser());
		parser.ParseQuery(sql);
		if (parser.statements.size() == 1 && parser.statements[0]->type == StatementType::SELECT_STATEMENT) {
			auto &sel_stmt = parser.statements[0]->Cast<SelectStatement>();
			if (sel_stmt.node && sel_stmt.node->type == QueryNodeType::SELECT_NODE) {
				auto &sel = sel_stmt.node->Cast<SelectNode>();
				const bool is_select_star =
				    sel.select_list.size() == 1 &&
				    sel.select_list[0]->GetExpressionType() == ExpressionType::STAR;
				if (is_select_star && sel.from_table && sel.from_table->type == TableReferenceType::BASE_TABLE) {
					auto &btr = sel.from_table->Cast<BaseTableRef>();
					auto qn = btr.GetQualifiedName();
					direct_schema = StringUtil::Lower(qn.Schema().GetIdentifierName());
					direct_name = StringUtil::Lower(qn.Name().GetIdentifierName());
				}
			}
		}
	} catch (...) {
	}

	for (auto it = spec.begin(); it != spec.end(); ++it) {
		if (!it.value().is_string()) {
			throw InvalidInputException("MESH_SCHEMA_CHANGED: malformed schema_hash value");
		}
		const string &qualified = it.key();
		const auto dot_pos = qualified.find('.');
		if (dot_pos == string::npos) {
			throw InvalidInputException("MESH_SCHEMA_CHANGED: invalid qualified table '%s'", qualified);
		}
		const string sname = qualified.substr(0, dot_pos);
		const string tname = qualified.substr(dot_pos + 1);
		const string expected = it.value().get<string>();

		vector<std::pair<string, string>> cols;
		bool is_view = false;
		conn.context->RunFunctionInTransaction([&]() {
			auto entry = Catalog::GetCatalog(*conn.context, Identifier(state_catalog))
			                 .GetEntry(*conn.context, CatalogType::TABLE_ENTRY, Identifier(sname), Identifier(tname),
			                           OnEntryNotFound::RETURN_NULL);
			if (!entry || entry->internal || IsInternalMeshSchema(sname)) {
				return;
			}
			if (entry->type == CatalogType::VIEW_ENTRY) {
				is_view = true;
				const bool matches_direct =
				    !direct_name.empty() && direct_name == StringUtil::Lower(tname) &&
				    (direct_schema.empty() || direct_schema == StringUtil::Lower(sname));
				if (matches_direct && result_names.size() == result_types.size() && !result_names.empty()) {
					for (size_t i = 0; i < result_names.size(); ++i) {
						cols.emplace_back(result_names[i], result_types[i].ToString());
					}
				} else {
					auto &view = entry->Cast<ViewCatalogEntry>();
					auto col_info = view.GetColumnInfo();
					if (col_info && !col_info->names.empty() && col_info->names.size() == col_info->types.size()) {
						for (size_t i = 0; i < col_info->names.size(); ++i) {
							cols.emplace_back(col_info->names[i].GetIdentifierName(), col_info->types[i].ToString());
						}
					} else {
						throw InvalidInputException(
						    "MESH_SCHEMA_CHANGED: view '%s.%s' has no cached column info on '%s'", sname, tname,
						    state.node_id);
					}
				}
			} else if (entry->type == CatalogType::TABLE_ENTRY) {
				for (const auto &col : entry->Cast<TableCatalogEntry>().GetColumns().Physical()) {
					cols.emplace_back(col.Name().GetIdentifierName(), col.Type().ToString());
				}
			}
		});
		if (cols.empty()) {
			throw InvalidInputException("MESH_SCHEMA_CHANGED: %s '%s.%s' no longer exists on '%s'",
			                            is_view ? "view" : "table", sname, tname, state.node_id);
		}
		const string live_hash = ComputeTableSchemaHash(sname, tname, cols);
		if (live_hash != expected) {
			throw InvalidInputException("MESH_SCHEMA_CHANGED: schema mismatch for '%s.%s' on '%s' (expected %s, got %s)",
			                            sname, tname, state.node_id, expected, live_hash);
		}
	}
}

void VerifySchemaHashOnOwner(DatabaseInstance &db, MeshInstanceState &state, const string &schema_hash_spec) {
	Connection conn(db);
	InvokeMeshHostConnectionMarker(state, conn);
	VerifySchemaHash(conn, state, schema_hash_spec);
}

namespace {

struct StatsComputeResult {
	string digest;
	string json;
};

StatsComputeResult ComputeStatsInternal(DatabaseInstance &db, MeshInstanceState &state, bool build_json) {
	struct ColStatsMeta {
		string name;
		uint64_t ndv = 0;
		uint64_t width_bytes = 8;
		bool has_min_max = false;
		string min_str;
		string max_str;
		bool has_null = true;
		bool has_no_null = true;
		bool has_string_stats = false;
		bool has_str_min_max = false;
		string str_min_hex;
		string str_max_hex;
		bool str_min_exact = false;
		bool str_max_exact = false;
		bool str_has_unicode = true;
		bool str_has_max_length = false;
		uint32_t str_max_length = 0;
	};
	struct TableStatsMeta {
		uint64_t row_count = 0;
		uint64_t approx_bytes = 0;
		vector<ColStatsMeta> columns;
	};
	std::map<string, std::map<string, TableStatsMeta>> schemas;

	string state_catalog;
	bool include_values;
	{
		std::lock_guard<std::mutex> guard(state.mu);
		state_catalog = state.state_catalog;
		// Under quack_oauth, STATS only authenticates and applies no per-table policy: leave out everything derived from
		// column values. In mesh_key mode every paired peer may read the tables anyway.
		include_values = state.auth_mode != "quack_oauth";
	}
	if (state_catalog.empty()) {
		return {};
	}

	auto estimate_type_width = [](const LogicalType &t) -> uint64_t {
		switch (t.id()) {
		case LogicalTypeId::BOOLEAN:
		case LogicalTypeId::TINYINT:
		case LogicalTypeId::UTINYINT:
			return 1;
		case LogicalTypeId::SMALLINT:
		case LogicalTypeId::USMALLINT:
			return 2;
		case LogicalTypeId::INTEGER:
		case LogicalTypeId::UINTEGER:
		case LogicalTypeId::FLOAT:
		case LogicalTypeId::DATE:
			return 4;
		case LogicalTypeId::BIGINT:
		case LogicalTypeId::UBIGINT:
		case LogicalTypeId::DOUBLE:
		case LogicalTypeId::TIMESTAMP:
		case LogicalTypeId::TIMESTAMP_SEC:
		case LogicalTypeId::TIMESTAMP_MS:
		case LogicalTypeId::TIMESTAMP_NS:
		case LogicalTypeId::TIMESTAMP_TZ:
		case LogicalTypeId::DECIMAL:
			return 8;
		case LogicalTypeId::HUGEINT:
		case LogicalTypeId::UHUGEINT:
		case LogicalTypeId::UUID:
			return 16;
		default:
			return 24;
		}
	};

	Connection conn(db);
	InvokeMeshHostConnectionMarker(state, conn);
	conn.BeginTransaction();
	try {
		auto &local_cat = Catalog::GetCatalog(*conn.context, Identifier(state_catalog));
		local_cat.ScanSchemas(*conn.context, [&](SchemaCatalogEntry &schema_entry) {
			const string sname = schema_entry.name.GetIdentifierName();
			if (IsInternalMeshSchema(sname)) {
				return;
			}
			schema_entry.Scan(*conn.context, CatalogType::TABLE_ENTRY, [&](CatalogEntry &entry) {
				if (entry.internal || entry.type != CatalogType::TABLE_ENTRY) {
					return;
				}
				auto &tbl = entry.Cast<TableCatalogEntry>();
				auto &meta = schemas[sname][tbl.name.GetIdentifierName()];
				meta.row_count = tbl.GetStorage().GetTotalRows();
				uint64_t row_width = 0;
				for (const auto &col : tbl.GetColumns().Physical()) {
					ColStatsMeta cmeta;
					cmeta.name = col.Name().GetIdentifierName();
					cmeta.width_bytes = estimate_type_width(col.Type());
					row_width += cmeta.width_bytes;
					if (meta.row_count == 0) {
						cmeta.ndv = 0;
						cmeta.has_null = false;
						cmeta.has_no_null = false;
						meta.columns.push_back(std::move(cmeta));
						continue;
					}
					auto st = tbl.GetStatistics(*conn.context, col.Oid());
					if (st) {
						idx_t dc = st->GetDistinctCount();
						cmeta.ndv = dc > 0 ? std::min<uint64_t>(dc, meta.row_count) : meta.row_count;
						cmeta.has_null = st->CanHaveNull();
						cmeta.has_no_null = st->CanHaveNoNull();
						if (include_values && st->GetStatsType() == StatisticsType::NUMERIC_STATS &&
						    NumericStats::HasMinMax(*st)) {
							Value min_v = NumericStats::Min(*st);
							Value max_v = NumericStats::Max(*st);
							if (!min_v.IsNull() && !max_v.IsNull()) {
								bool finite_ok = true;
								if (col.Type().id() == LogicalTypeId::FLOAT) {
									finite_ok = std::isfinite(min_v.GetValue<float>()) &&
									            std::isfinite(max_v.GetValue<float>());
								} else if (col.Type().id() == LogicalTypeId::DOUBLE) {
									finite_ok = std::isfinite(min_v.GetValue<double>()) &&
									            std::isfinite(max_v.GetValue<double>());
								}
								if (finite_ok) {
									cmeta.has_min_max = true;
									cmeta.min_str = min_v.ToString();
									cmeta.max_str = max_v.ToString();
								}
							}
						} else if (include_values && col.Type().id() == LogicalTypeId::VARCHAR &&
						           st->GetStatsType() == StatisticsType::STRING_STATS) {
							cmeta.has_string_stats = true;
							cmeta.str_has_unicode = StringStats::CanContainUnicode(*st);
							cmeta.str_has_max_length = StringStats::HasMaxStringLength(*st);
							if (cmeta.str_has_max_length) {
								cmeta.str_max_length = StringStats::MaxStringLength(*st);
							}
							if (StringStats::HasMinMax(*st)) {
								string min_raw = StringStats::Min(*st);
								string max_raw = StringStats::Max(*st);
								StringStatsType min_type = StringStats::GetMinType(*st);
								StringStatsType max_type = StringStats::GetMaxType(*st);
								constexpr size_t kMaxPrefixBytes = StringStatsData::CURRENT_MAX_STRING_MINMAX_SIZE;
								if (min_raw.size() > kMaxPrefixBytes) {
									min_raw.resize(kMaxPrefixBytes);
									min_type = StringStatsType::TRUNCATED_STATS;
								}
								if (max_raw.size() > kMaxPrefixBytes) {
									max_raw.resize(kMaxPrefixBytes);
									max_type = StringStatsType::TRUNCATED_STATS;
								}
								cmeta.has_str_min_max = true;
								cmeta.str_min_hex = HexEncode(reinterpret_cast<const uint8_t *>(min_raw.data()), min_raw.size());
								cmeta.str_max_hex = HexEncode(reinterpret_cast<const uint8_t *>(max_raw.data()), max_raw.size());
								cmeta.str_min_exact = (min_type == StringStatsType::EXACT_STATS);
								cmeta.str_max_exact = (max_type == StringStatsType::EXACT_STATS);
							}
						}
					} else {
						cmeta.ndv = meta.row_count;
					}
					meta.columns.push_back(std::move(cmeta));
				}
				meta.approx_bytes = meta.row_count * std::max<uint64_t>(row_width, 8);
			});
		});
		conn.Commit();
	} catch (...) {
		conn.Rollback();
		throw;
	}

	Json schemas_json = Json::object();
	string digest_input;
	for (const auto &sp : schemas) {
		Json tables_json = Json::object();
		for (const auto &tp : sp.second) {
			digest_input += sp.first + "." + tp.first + "=" + std::to_string(tp.second.row_count) + ":" +
			                std::to_string(tp.second.approx_bytes);
			Json cols = Json::object();
			for (const auto &c : tp.second.columns) {
				digest_input += ";" + c.name + ":" + std::to_string(c.ndv) + ":" + (c.has_null ? "1" : "0") +
				                (c.has_no_null ? "1" : "0");
				if (c.has_min_max) {
					digest_input += "[" + c.min_str + "," + c.max_str + "]";
				}
				if (c.has_string_stats) {
					digest_input += ":s" + string(c.str_has_unicode ? "1" : "0") +
					                (c.str_has_max_length ? ("L" + std::to_string(c.str_max_length)) : "L?");
					if (c.has_str_min_max) {
						digest_input += "[" + c.str_min_hex + (c.str_min_exact ? "E" : "T") + "," + c.str_max_hex +
						                (c.str_max_exact ? "E" : "T") + "]";
					}
				}
				if (build_json) {
					Json cj = Json::object();
					cj["ndv"] = c.ndv;
					cj["has_null"] = c.has_null;
					cj["has_no_null"] = c.has_no_null;
					if (c.has_min_max) {
						cj["min"] = c.min_str;
						cj["max"] = c.max_str;
					}
					if (c.has_string_stats) {
						cj["has_unicode"] = c.str_has_unicode;
						cj["has_max_string_length"] = c.str_has_max_length;
						if (c.str_has_max_length) {
							cj["max_string_length"] = c.str_max_length;
						}
						if (c.has_str_min_max) {
							cj["str_min_hex"] = c.str_min_hex;
							cj["str_max_hex"] = c.str_max_hex;
							cj["str_min_exact"] = c.str_min_exact;
							cj["str_max_exact"] = c.str_max_exact;
						}
					}
					cols[c.name] = std::move(cj);
				}
			}
			digest_input += "\n";
			if (build_json) {
				Json tbl = Json::object();
				tbl["row_count"] = tp.second.row_count;
				tbl["approx_bytes"] = tp.second.approx_bytes;
				tbl["columns"] = std::move(cols);
				tables_json[tp.first] = std::move(tbl);
			}
		}
		if (build_json) {
			schemas_json[sp.first] = std::move(tables_json);
		}
	}
	std::array<uint8_t, quack_mesh::kSha256DigestBytes> st_digest{};
	quack_mesh::Sha256(reinterpret_cast<const uint8_t *>(digest_input.data()), digest_input.size(), st_digest);
	StatsComputeResult out;
	out.digest = HexEncode(st_digest.data(), st_digest.size());
	if (build_json) {
		Json root = Json::object();
		root["stats_digest"] = out.digest;
		root["schemas"] = std::move(schemas_json);
		out.json = root.dump();
	}
	return out;
}

} // namespace

string ComputeStatsJsonAndDigest(DatabaseInstance &db, MeshInstanceState &state) {
	return ComputeStatsInternal(db, state, /*build_json=*/true).json;
}

string ComputeLocalStatsDigest(DatabaseInstance &db, MeshInstanceState &state) {
	return ComputeStatsInternal(db, state, /*build_json=*/false).digest;
}

} // namespace duckdb
