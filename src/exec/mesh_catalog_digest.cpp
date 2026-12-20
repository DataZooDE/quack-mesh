#include "quack_mesh/mesh_exec.hpp"
#include "quack_mesh/crypto_ed25519.hpp"
#include "quack_mesh/mesh_host.hpp"
#include "quack_mesh/mesh_state.hpp"

#include "duckdb/catalog/catalog.hpp"
#include "duckdb/catalog/catalog_entry/schema_catalog_entry.hpp"
#include "duckdb/catalog/catalog_entry/table_catalog_entry.hpp"
#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/prepared_statement.hpp"
#include "duckdb/storage/data_table.hpp"
#include "duckdb/storage/statistics/base_statistics.hpp"

#include <nlohmann/json.hpp>

#include <array>
#include <map>
#include <vector>

namespace duckdb {

namespace {

using Json = nlohmann::json;

string HexEncodeSha256(const std::array<uint8_t, quack_mesh::kSha256DigestBytes> &digest) {
	static constexpr char kHex[] = "0123456789abcdef";
	string out;
	out.reserve(digest.size() * 2);
	for (uint8_t b : digest) {
		out.push_back(kHex[(b >> 4) & 0x0F]);
		out.push_back(kHex[b & 0x0F]);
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
	return HexEncodeSha256(digest);
}

string ComputeCatalogJsonAndDigest(DatabaseInstance &db, MeshInstanceState &state) {
	struct TableEntryMeta {
		string table_type;
		vector<std::pair<string, string>> columns;
	};
	std::map<string, std::map<string, TableEntryMeta>> schemas;
	vector<std::pair<string, string>> views_to_prepare;

	Connection conn(db);
	InvokeMeshHostConnectionMarker(state, conn);
	conn.BeginTransaction();
	try {
		auto &local_cat = Catalog::GetCatalog(*conn.context, Identifier(state.state_catalog));
		local_cat.ScanSchemas(*conn.context, [&](SchemaCatalogEntry &schema_entry) {
			const string sname = schema_entry.name.GetIdentifierName();
			const string lsname = StringUtil::Lower(sname);
			if (lsname == "_quack_mesh" || lsname == "mesh_tmp" || lsname == "information_schema" ||
			    lsname == "pg_catalog") {
				return;
			}
			schema_entry.Scan(*conn.context, CatalogType::TABLE_ENTRY, [&](CatalogEntry &entry) {
				if (entry.internal) {
					return;
				}
				if (entry.type == CatalogType::VIEW_ENTRY) {
					views_to_prepare.emplace_back(sname, entry.name.GetIdentifierName());
					return;
				}
				if (entry.type != CatalogType::TABLE_ENTRY) {
					return;
				}
				auto &tbl = entry.Cast<TableCatalogEntry>();
				auto &meta = schemas[sname][tbl.name.GetIdentifierName()];
				meta.table_type = "BASE TABLE";
				for (const auto &col : tbl.GetColumns().Physical()) {
					meta.columns.emplace_back(col.Name().GetIdentifierName(), col.Type().ToString());
				}
			});
		});
		for (const auto &vp : views_to_prepare) {
			const string q = "SELECT * FROM " + QuoteMeshSqlIdentifier(state.state_catalog) + "." +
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
				meta.columns.emplace_back(vnames[i], vtypes[i].ToString());
			}
		}
		conn.Commit();
	} catch (...) {
		conn.Rollback();
		throw;
	}

	Json root = Json::object();
	Json schemas_json = Json::object();
	string digest_input;
	for (const auto &sp : schemas) {
		Json tables_json = Json::object();
		for (const auto &tp : sp.second) {
			const string shash = ComputeTableSchemaHash(sp.first, tp.first, tp.second.columns);
			digest_input += sp.first + "." + tp.first + "=" + shash + "\n";

			Json tbl = Json::object();
			tbl["table_type"] = tp.second.table_type;
			tbl["schema_hash"] = shash;
			Json cols = Json::array();
			for (const auto &cp : tp.second.columns) {
				Json c = Json::object();
				c["name"] = cp.first;
				c["type"] = cp.second;
				cols.push_back(std::move(c));
			}
			tbl["columns"] = std::move(cols);
			tables_json[tp.first] = std::move(tbl);
		}
		schemas_json[sp.first] = std::move(tables_json);
	}
	std::array<uint8_t, quack_mesh::kSha256DigestBytes> cat_digest{};
	quack_mesh::Sha256(reinterpret_cast<const uint8_t *>(digest_input.data()), digest_input.size(), cat_digest);
	root["catalog_digest"] = HexEncodeSha256(cat_digest);
	root["schemas"] = std::move(schemas_json);
	return root.dump();
}

void VerifySchemaHashOnOwner(DatabaseInstance &db, MeshInstanceState &state, const string &schema_hash_spec) {
	Json spec = Json::parse(schema_hash_spec, nullptr, false);
	if (spec.is_discarded() || !spec.is_object()) {
		throw InvalidInputException("MESH_SCHEMA_CHANGED: invalid schema_hash specification");
	}
	Connection conn(db);
	InvokeMeshHostConnectionMarker(state, conn);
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
		bool found = false;
		conn.BeginTransaction();
		try {
			auto &local_cat = Catalog::GetCatalog(*conn.context, Identifier(state.state_catalog));
			auto entry = local_cat.GetEntry(*conn.context, CatalogType::TABLE_ENTRY, Identifier(sname),
			                                Identifier(tname), OnEntryNotFound::RETURN_NULL);
			if (entry) {
				if (entry->type == CatalogType::VIEW_ENTRY) {
					is_view = true;
					found = true;
				} else if (entry->type == CatalogType::TABLE_ENTRY) {
					auto &tbl = entry->Cast<TableCatalogEntry>();
					for (const auto &col : tbl.GetColumns().Physical()) {
						cols.emplace_back(col.Name().GetIdentifierName(), col.Type().ToString());
					}
					found = true;
				}
			}
			conn.Commit();
		} catch (...) {
			conn.Rollback();
			throw;
		}
		if (is_view) {
			const string q = "SELECT * FROM " + QuoteMeshSqlIdentifier(state.state_catalog) + "." +
			                 QuoteMeshSqlIdentifier(sname) + "." + QuoteMeshSqlIdentifier(tname) + " LIMIT 0";
			auto prep = conn.Prepare(q);
			if (prep->HasError()) {
				found = false;
			} else {
				const auto &vnames = prep->GetNames();
				const auto &vtypes = prep->GetTypes();
				for (size_t i = 0; i < vnames.size() && i < vtypes.size(); ++i) {
					cols.emplace_back(vnames[i], vtypes[i].ToString());
				}
			}
		}
		if (!found || cols.empty()) {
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

string ComputeStatsJsonAndDigest(DatabaseInstance &db, MeshInstanceState &state) {
	struct ColStatsMeta {
		string name;
		uint64_t ndv = 0;
		uint64_t width_bytes = 8;
	};
	struct TableStatsMeta {
		uint64_t row_count = 0;
		uint64_t approx_bytes = 0;
		vector<ColStatsMeta> columns;
	};
	std::map<string, std::map<string, TableStatsMeta>> schemas;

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
		auto &local_cat = Catalog::GetCatalog(*conn.context, Identifier(state.state_catalog));
		local_cat.ScanSchemas(*conn.context, [&](SchemaCatalogEntry &schema_entry) {
			const string sname = schema_entry.name.GetIdentifierName();
			const string lsname = StringUtil::Lower(sname);
			if (lsname == "_quack_mesh" || lsname == "mesh_tmp" || lsname == "information_schema" ||
			    lsname == "pg_catalog") {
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
					auto st = tbl.GetStatistics(*conn.context, col.Oid());
					if (st) {
						idx_t dc = st->GetDistinctCount();
						cmeta.ndv = dc > 0 ? std::min<uint64_t>(dc, meta.row_count) : meta.row_count;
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

	Json root = Json::object();
	Json schemas_json = Json::object();
	string digest_input;
	for (const auto &sp : schemas) {
		Json tables_json = Json::object();
		for (const auto &tp : sp.second) {
			digest_input += sp.first + "." + tp.first + "=" + std::to_string(tp.second.row_count) + ":" +
			                std::to_string(tp.second.approx_bytes) + "\n";
			Json tbl = Json::object();
			tbl["row_count"] = tp.second.row_count;
			tbl["approx_bytes"] = tp.second.approx_bytes;
			Json cols = Json::object();
			for (const auto &c : tp.second.columns) {
				Json cj = Json::object();
				cj["ndv"] = c.ndv;
				cols[c.name] = std::move(cj);
			}
			tbl["columns"] = std::move(cols);
			tables_json[tp.first] = std::move(tbl);
		}
		schemas_json[sp.first] = std::move(tables_json);
	}
	std::array<uint8_t, quack_mesh::kSha256DigestBytes> st_digest{};
	quack_mesh::Sha256(reinterpret_cast<const uint8_t *>(digest_input.data()), digest_input.size(), st_digest);
	root["stats_digest"] = HexEncodeSha256(st_digest);
	root["schemas"] = std::move(schemas_json);
	return root.dump();
}

} // namespace duckdb
