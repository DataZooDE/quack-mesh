#include "quack_mesh/auth_bridge_core.hpp"

#include <cctype>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace quack_mesh {

namespace {

std::string ToLowerAscii(const std::string &s) {
	std::string out;
	out.reserve(s.size());
	for (unsigned char c : s) {
		out.push_back(static_cast<char>(std::tolower(c)));
	}
	return out;
}

std::string EscapeSingleQuoted(const std::string &s) {
	std::string out;
	out.reserve(s.size() + 2);
	out.push_back('\'');
	for (char c : s) {
		if (c == '\'') {
			out.push_back('\'');
		}
		out.push_back(c);
	}
	out.push_back('\'');
	return out;
}

} // namespace

bool IsAllowedRemoteMeshFunction(const std::string &lower_name) {
	static const std::unordered_set<std::string_view> kStrictAllowed = {
	    // Operators
	    "+", "-", "*", "/", "//", "%", "=", "==", "<>", "!=", "<", "<=", ">", ">=", "||", "~~", "!~~", "~~*", "!~~*",
	    "~~~", "!~~~", "~", "!~", "~*", "!~*", "&", "|", "^", "<<", ">>", "**", "<=>", "<->", "<@", "@>", "@", "&&",
	    "^@", "!", "!__postfix", "is_distinct_from", "is_not_distinct_from", "and", "or", "not", "like_escape",
	    "not_like_escape", "ilike_escape", "not_ilike_escape", "similar_to_escape", "not_similar_to_escape",
	    "between", "in", "case", "cast", "try_cast", "negate", "positive", "add", "subtract", "multiply", "divide",
	    "modulo", "fdiv", "mod",
	    // Null & conditional helpers
	    "coalesce", "nullif", "ifnull", "if", "isnan", "isinf", "isfinite", "typeof", "get_type", "alias",
	    // Math & numeric
	    "abs", "acos", "acosh", "asin", "asinh", "atan", "atan2", "atanh", "binom", "cbrt", "ceil", "ceiling", "cos",
	    "cosh", "cot", "degrees", "even", "exp", "factorial", "floor", "gamma", "gcd", "greatest",
	    "greatest_common_divisor", "lcm", "least", "least_common_multiple", "lgamma", "ln", "log", "log10", "log2",
	    "nextafter", "pi", "pow", "power", "radians", "round", "round_even", "roundbankers", "sign", "signbit", "sin",
	    "sinh", "sqrt", "tan", "tanh", "trunc", "xor", "bit_count", "bit_and", "bit_or", "bit_xor", "bit_position",
	    "get_bit", "set_bit", "bitstring", "bitstring_agg", "bitstring_byte_comparable", "bin", "unbin", "hex", "unhex",
	    "to_base", "to_hex", "from_hex", "to_base64", "from_base64", "base64", "encode", "decode", "to_binary",
	    "from_binary",
	    // Strings & regex (pure)
	    "ascii", "bar", "char_length", "character_length", "chr", "concat", "concat_ws", "contains",
	    "damerau_levenshtein", "editdist3", "ends_with", "format", "format_bytes", "formatreadablesize",
	    "formatreadabledecimalsize", "hamming", "ilike", "instr", "jaccard", "jaro_similarity",
	    "jaro_winkler_similarity", "lcase", "left", "left_grapheme", "len", "length", "length_grapheme",
	    "levenshtein", "like", "lower", "lpad", "ltrim", "md5", "md5_number", "md5_number_lower", "md5_number_upper",
	    "mismatches", "nfc_normalize", "ord", "position", "prefix", "printf", "regexp_escape", "regexp_extract",
	    "regexp_extract_all", "regexp_full_match", "regexp_matches", "regexp_replace", "regexp_split_to_array",
	    "repeat", "replace", "reverse", "right", "right_grapheme", "rpad", "rtrim", "sha1", "sha256", "split",
	    "split_part", "starts_with", "str_split", "string_split", "string_split_regex", "string_to_array",
	    "strip_accents", "strlen", "strpos", "substr", "substring", "substring_grapheme", "suffix", "translate",
	    "trim", "ucase", "unicode", "upper", "url_decode", "url_encode", "hash", "hmac", "bit_length",
	    "octet_length", "overlay",
	    // Date, time & intervals
	    "age", "century", "date_add", "date_diff", "date_part", "date_sub", "date_trunc", "datediff", "datepart",
	    "datesub", "datetrunc", "day", "dayname", "dayofmonth", "dayofweek", "dayofyear", "decade", "epoch",
	    "epoch_ms", "epoch_ns", "epoch_us", "era", "hour", "isodow", "isoyear", "julian", "last_day", "make_date",
	    "make_time", "make_timestamp", "make_timestamp_ms", "make_timestamp_ns", "make_timestamptz", "microsecond",
	    "millennium", "millisecond", "minute", "month", "monthname", "nanosecond", "normalized_interval", "now",
	    "get_current_timestamp", "quarter", "second", "strftime", "strptime", "time_bucket", "timezone",
	    "timezone_hour", "timezone_minute", "to_centuries", "to_days", "to_decades", "to_hours", "to_microseconds",
	    "to_millennia", "to_milliseconds", "to_minutes", "to_months", "to_quarters", "to_seconds", "to_timestamp",
	    "to_weeks", "to_years", "today", "transaction_timestamp", "try_strptime", "week", "weekday", "weekofyear", "year",
	    "yearweek", "days_in_month",
	    // Lists, arrays, structs, maps & unions
	    "array_agg", "array_aggr", "array_aggregate", "array_append", "array_apply", "array_cat", "array_concat",
	    "array_contains", "array_cosine_distance", "array_cosine_similarity", "array_cross_product", "array_distance",
	    "array_distinct", "array_dot_product", "array_extract", "array_filter", "array_grade_up", "array_has",
	    "array_has_all", "array_has_any", "array_indexof", "array_inner_product", "array_intersect", "array_length",
	    "array_negative_dot_product", "array_negative_inner_product", "array_pop_back", "array_pop_front",
	    "array_position", "array_prepend", "array_reduce", "array_resize", "array_reverse", "array_reverse_sort",
	    "array_slice", "array_sort", "array_to_string", "array_transform", "array_unique", "array_value",
	    "cardinality", "element_at", "flatten", "grade_up", "list", "list_aggr", "list_aggregate", "list_any_value",
	    "list_append", "list_apply", "list_bool_and", "list_bool_or", "list_cat", "list_concat", "list_contains",
	    "list_cosine_distance", "list_cosine_similarity", "list_distinct", "list_distance", "list_dot_product",
	    "list_element", "list_extract", "list_filter", "list_grade_up", "list_has", "list_has_all", "list_has_any",
	    "list_indexof", "list_inner_product", "list_intersect", "list_max", "list_median", "list_min",
	    "list_negative_dot_product", "list_negative_inner_product", "list_pack", "list_position", "list_prepend",
	    "list_avg", "list_count", "list_first", "list_product", "list_reduce", "list_resize", "list_reverse",
	    "list_reverse_sort", "list_slice", "list_sort", "list_string_agg", "list_sum", "list_transform", "list_unique",
	    "list_value", "list_where", "list_zip", "listagg", "map", "map_concat", "map_contains", "map_entries",
	    "map_extract", "map_extract_value", "map_from_entries", "map_keys", "map_values", "reduce", "row",
	    "struct_concat", "struct_extract", "struct_insert", "struct_keys", "struct_pack", "struct_update",
	    "struct_values", "union_extract", "union_tag", "union_value", "unpivot_list",
	    "enum_code", "enum_first", "enum_last", "enum_range", "enum_range_boundary",
	    "range", "generate_series", "unnest", "apply", "filter", "aggregate",
	    // Pure JSON read/extract/construct (explicitly excluding json_serialize_plan/sql & json_execute_serialized_sql)
	    "->", "->>", "json", "json_array", "json_array_length", "json_contains", "json_exists", "json_extract",
	    "json_extract_string",
	    "json_group_array", "json_group_object", "json_group_structure", "json_keys", "json_merge_patch",
	    "json_object", "json_quote", "json_serialize", "json_structure", "json_transform", "json_transform_strict",
	    "json_type", "json_valid", "json_value", "to_json", "row_to_json", "array_to_json",
	    // Aggregates & statistical functions
	    "any_value", "approx_count_distinct", "approx_quantile", "approx_top_k", "arg_max", "arg_max_null",
	    "arg_max_nulls_last", "arg_min", "arg_min_null", "arg_min_nulls_last", "argmax", "argmin", "avg",
	    "bool_and", "bool_or", "corr", "count", "count_if", "count_star", "countif", "covar_pop", "covar_samp",
	    "entropy", "favg", "first", "fsum", "geomean", "group_concat", "histogram", "histogram_exact",
	    "is_histogram_other_bin", "kahan_sum", "kurtosis", "kurtosis_pop", "last", "mad", "max", "max_by", "mean",
	    "median", "min", "min_by", "mode", "product", "quantile", "quantile_cont", "quantile_disc", "regr_avgx",
	    "regr_avgy", "regr_count", "regr_intercept", "regr_r2", "regr_slope", "regr_sxx", "regr_sxy", "regr_syy",
	    "reservoir_quantile", "sem", "skewness", "stats", "stddev", "stddev_pop", "stddev_samp", "string_agg", "sum",
	    "sum_no_overflow", "sumkahan", "var_pop", "var_samp", "variance", "wavg", "weighted_avg", "equi_width_bins",
	    "lttb", "fmod",
	    "variant_group_object",
	    // Window functions
	    "cume_dist", "dense_rank", "first_value", "lag", "last_value", "lead", "nth_value", "ntile", "percent_rank",
	    "rank", "rank_dense", "row_number",
	    // UUID (pure) & quack_mesh bloom predicate
	    "gen_random_uuid", "uuid", "uuid_extract_timestamp", "uuid_extract_version", "uuidv4", "uuidv7",
	    "mesh_bloom_contains",
	    // Pure type helper
	    "can_cast_implicitly",
	};
	return kStrictAllowed.find(lower_name) != kStrictAllowed.end();
}

bool IsAllowedRemoteMeshTableFunction(const std::string &lower_name) {
	static const std::unordered_set<std::string_view> kAllowed = {
	    "range",
	    "generate_series",
	    "unnest",
	    "json_each",
	    "json_tree",
	};
	return kAllowed.find(lower_name) != kAllowed.end();
}

bool IsForbiddenRemoteMeshFunction(const std::string &lower_name) {
	return !IsAllowedRemoteMeshFunction(lower_name);
}

std::string AuthModeToString(AuthMode mode) {
	return (mode == AuthMode::QUACK_OAUTH) ? "quack_oauth" : "mesh_key";
}

bool ParseAuthMode(const std::string &s, AuthMode &out) {
	const std::string lower = ToLowerAscii(s);
	if (lower == "quack_oauth") {
		out = AuthMode::QUACK_OAUTH;
		return true;
	}
	if (lower == "mesh_key") {
		out = AuthMode::MESH_KEY;
		return true;
	}
	return false;
}

bool BuildQuackOAuthAuthorizeSql(const std::string &jwt, const std::string &fragment_sql, std::string &sql_out,
                                 std::string &err) {
	sql_out.clear();
	err.clear();
	if (jwt.empty() || jwt.find('\0') != std::string::npos) {
		err = "JWT must be non-empty and cannot contain NUL bytes";
		return false;
	}
	if (fragment_sql.find('\0') != std::string::npos) {
		err = "fragment_sql cannot contain NUL bytes";
		return false;
	}
	const std::string sql_arg = fragment_sql.empty() ? "NULL" : EscapeSingleQuoted(fragment_sql);
	// Fully qualified: a macro of the same name in a user schema must not replace the authorizer.
	sql_out =
	    "SELECT r.allowed, r.reason, r.subject, r.\"action\" FROM (SELECT system.main.quack_oauth_authorize_sql(" +
	    EscapeSingleQuoted(jwt) + ", " + sql_arg + ") AS r)";
	return true;
}

AuthzDecision EvaluateMeshKeyFallback(bool is_write, bool allow_writes, bool signature_verified) {
	if (!signature_verified) {
		return {false, "MESH_BAD_SIGNATURE", "Ed25519 envelope signature verification failed"};
	}
	if (is_write && !allow_writes) {
		return {false, "MESH_AUTHZ_DENIED", "writes are denied by default in mesh_key fallback mode"};
	}
	return {true, "OK", "authorized via Ed25519 mesh_key fallback"};
}

} // namespace quack_mesh
