#include "sentinel/core/config.hpp"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <initializer_list>
#include <iterator>
#include <set>
#include <sstream>
#include <stdexcept>
#include <toml++/toml.hpp>
#include <type_traits>
#include <utility>

#include "sentinel/core/io.hpp"

namespace sentinel {
namespace {

// Thrown inside this module only; parse_config converts it to a Result error.
struct ConfigError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

template <typename T>
std::optional<T> get(const toml::table& tbl, std::string_view key, const char* type,
                     const std::string& where) {
    const toml::node* node = tbl.get(key);
    if (!node) return std::nullopt;
    std::optional<T> value;
    if constexpr (std::is_same_v<T, double>) {
        if (node->is_number()) value = node->value<double>();
    } else {
        value = node->value_exact<T>();
    }
    if (!value) throw ConfigError(where + "'" + std::string(key) + "' must be " + type);
    return value;
}

std::vector<std::string> get_strings(const toml::table& tbl, std::string_view key,
                                     const std::string& where) {
    const toml::node* node = tbl.get(key);
    if (!node) return {};
    const std::string message = where + "'" + std::string(key) + "' must be an array of strings";
    const toml::array* arr = node->as_array();
    if (!arr) throw ConfigError(message);
    std::vector<std::string> out;
    for (const auto& item : *arr) {
        auto value = item.value_exact<std::string>();
        if (!value) throw ConfigError(message);
        out.push_back(std::move(*value));
    }
    return out;
}

void warn_unknown(const toml::table& tbl, std::initializer_list<std::string_view> known,
                  const std::string& where, std::vector<std::string>& warnings) {
    for (const auto& [key, value] : tbl) {
        if (std::find(known.begin(), known.end(), key.str()) == known.end()) {
            warnings.push_back(where + "unknown key '" + std::string(key.str()) + "' ignored");
        }
    }
}

Severity parse_severity(const std::string& text, const std::string& where) {
    if (const auto s = severity_from_string(text)) return *s;
    throw ConfigError(where + "unknown severity '" + text + "' (use low, medium, high, critical)");
}

std::optional<double> get_fraction(const toml::table& tbl, std::string_view key,
                                   const std::string& where) {
    const auto value = get<double>(tbl, key, "a number", where);
    if (value && !(*value >= 0.0 && *value <= 1.0)) {
        throw ConfigError(where + "'" + std::string(key) + "' must be between 0 and 1");
    }
    return value;
}

Settings parse_settings(const toml::table& tbl, const std::string& source,
                        const std::filesystem::path& base_dir, std::vector<std::string>& warnings) {
    const std::string where = source + ": [settings] ";
    warn_unknown(tbl,
                 {"max_file_size_mb", "workers", "redact", "entropy", "baseline", "exclude",
                  "disabled_rules", "fail_on", "min_confidence"},
                 where, warnings);
    Settings s;
    s.max_file_size_mb = get<double>(tbl, "max_file_size_mb", "a number", where);
    // The upper bound keeps the conversion to bytes well defined (and rejects nan/inf).
    if (s.max_file_size_mb && !(*s.max_file_size_mb > 0 && *s.max_file_size_mb <= 1048576)) {
        throw ConfigError(where + "'max_file_size_mb' must be between 0 and 1048576");
    }
    if (const auto w = get<std::int64_t>(tbl, "workers", "an integer", where)) {
        if (*w < 0 || *w > 256) throw ConfigError(where + "'workers' must be between 0 and 256");
        s.workers = static_cast<int>(*w);
    }
    s.redact = get<bool>(tbl, "redact", "true or false", where);
    s.entropy = get<bool>(tbl, "entropy", "true or false", where);
    if (const auto b = get<std::string>(tbl, "baseline", "a string", where)) {
        s.baseline = base_dir / *b;
    }
    if (const auto sev = get<std::string>(tbl, "fail_on", "a string", where)) {
        s.fail_on = parse_severity(*sev, where);
    }
    s.min_confidence = get_fraction(tbl, "min_confidence", where);
    s.exclude = get_strings(tbl, "exclude", where);
    s.disabled_rules = get_strings(tbl, "disabled_rules", where);
    return s;
}

Rule parse_rule(const toml::table& tbl, std::size_t index, const std::string& source,
                std::vector<std::string>& warnings) {
    std::string where = source + ": rule #" + std::to_string(index + 1) + ": ";
    Rule r;
    r.id = get<std::string>(tbl, "id", "a string", where).value_or("");
    if (r.id.empty()) throw ConfigError(where + "missing 'id'");
    where = source + ": rule '" + r.id + "': ";
    warn_unknown(tbl,
                 {"id", "description", "regex", "secret_group", "keywords", "stopwords", "tags",
                  "entropy_min", "severity", "confidence", "allowlist"},
                 where, warnings);
    r.description = get<std::string>(tbl, "description", "a string", where).value_or("");
    r.regex = get<std::string>(tbl, "regex", "a string", where).value_or("");
    if (r.regex.empty()) throw ConfigError(where + "missing 'regex'");
    const auto group = get<std::int64_t>(tbl, "secret_group", "an integer", where).value_or(0);
    if (group < 0 || group > 65535) throw ConfigError(where + "invalid 'secret_group'");
    r.secret_group = static_cast<int>(group);
    r.keywords = get_strings(tbl, "keywords", where);
    r.stopwords = get_strings(tbl, "stopwords", where);
    r.tags = get_strings(tbl, "tags", where);
    r.entropy_min = get<double>(tbl, "entropy_min", "a number", where);
    if (const auto sev = get<std::string>(tbl, "severity", "a string", where)) {
        r.severity = parse_severity(*sev, where);
    }
    r.confidence = get_fraction(tbl, "confidence", where).value_or(1.0);
    if (const toml::node* node = tbl.get("allowlist")) {
        const toml::table* allow = node->as_table();
        if (!allow) throw ConfigError(where + "'allowlist' must be a table");
        warn_unknown(*allow, {"paths", "regexes"}, where + "allowlist: ", warnings);
        r.allow_paths = get_strings(*allow, "paths", where);
        r.allow_regexes = get_strings(*allow, "regexes", where);
    }
    return r;
}

const toml::table* get_table(const toml::table& root, std::string_view key,
                             const std::string& source) {
    const toml::node* node = root.get(key);
    if (!node) return nullptr;
    const toml::table* tbl = node->as_table();
    if (!tbl) throw ConfigError(source + ": '" + std::string(key) + "' must be a table");
    return tbl;
}

template <typename T>
void override_with(std::optional<T>& base, std::optional<T>& over) {
    if (over) base = std::move(over);
}

template <typename T>
void append(std::vector<T>& base, std::vector<T>& over) {
    base.insert(base.end(), std::make_move_iterator(over.begin()),
                std::make_move_iterator(over.end()));
}

std::vector<std::string> keys_set(const Settings& s) {
    std::vector<std::string> keys;
    const auto add = [&](bool is_set, const char* key) {
        if (is_set) keys.emplace_back(key);
    };
    add(s.max_file_size_mb.has_value(), "max_file_size_mb");
    add(s.workers.has_value(), "workers");
    add(s.redact.has_value(), "redact");
    add(s.entropy.has_value(), "entropy");
    add(s.fail_on.has_value(), "fail_on");
    add(s.min_confidence.has_value(), "min_confidence");
    add(s.baseline.has_value(), "baseline");
    return keys;
}

template <typename T>
std::string toml_text(const T& value) {
    std::ostringstream out;
    if constexpr (std::is_same_v<T, std::vector<std::string>>) {
        toml::array items;
        for (const auto& item : value) items.push_back(item);
        out << items;
    } else {
        out << toml::value<T>(value);
    }
    return out.str();
}

}  // namespace

Result<Config> parse_config(std::string_view text, const std::string& source,
                            const std::filesystem::path& base_dir) {
    try {
        const toml::table root = toml::parse(text, source);
        Config cfg;
        warn_unknown(root, {"settings", "rules", "allowlist"}, source + ": ", cfg.warnings);

        if (const auto* tbl = get_table(root, "settings", source)) {
            cfg.settings = parse_settings(*tbl, source, base_dir, cfg.warnings);
        }
        if (const auto* tbl = get_table(root, "allowlist", source)) {
            const std::string where = source + ": [allowlist] ";
            warn_unknown(*tbl, {"paths", "regexes", "stopwords"}, where, cfg.warnings);
            cfg.allowlist.path_patterns = get_strings(*tbl, "paths", where);
            cfg.allowlist.regex_patterns = get_strings(*tbl, "regexes", where);
            cfg.allowlist.stopwords = get_strings(*tbl, "stopwords", where);
        }
        if (const toml::node* node = root.get("rules")) {
            const toml::array* arr = node->as_array();
            if (!arr) throw ConfigError(source + ": 'rules' must be an array ([[rules]])");
            std::set<std::string> ids;
            for (std::size_t i = 0; i < arr->size(); ++i) {
                const toml::table* tbl = arr->get(i)->as_table();
                if (!tbl) throw ConfigError(source + ": 'rules' must contain only tables");
                Rule r = parse_rule(*tbl, i, source, cfg.warnings);
                if (!ids.insert(r.id).second) {
                    throw ConfigError(source + ": duplicate rule id '" + r.id + "'");
                }
                cfg.rules.push_back(std::move(r));
            }
        }
        return Result<Config>::ok(std::move(cfg));
    } catch (const toml::parse_error& e) {
        std::ostringstream msg;
        msg << source << ":" << e.source().begin.line << ":" << e.source().begin.column << ": "
            << e.description();
        return Result<Config>::err(msg.str());
    } catch (const ConfigError& e) {
        return Result<Config>::err(e.what());
    }
}

Result<Config> load_config_file(const std::filesystem::path& path) {
    const auto text = read_small_file(path);
    if (!text) return Result<Config>::err(path.string() + ": " + text.error().message);
    return parse_config(text.value(), path.string(), path.parent_path());
}

void merge_config(Config& base, Config over) {
    override_with(base.settings.max_file_size_mb, over.settings.max_file_size_mb);
    override_with(base.settings.workers, over.settings.workers);
    override_with(base.settings.redact, over.settings.redact);
    override_with(base.settings.entropy, over.settings.entropy);
    override_with(base.settings.fail_on, over.settings.fail_on);
    override_with(base.settings.min_confidence, over.settings.min_confidence);
    override_with(base.settings.baseline, over.settings.baseline);
    append(base.settings.exclude, over.settings.exclude);
    append(base.settings.disabled_rules, over.settings.disabled_rules);
    append(base.allowlist.path_patterns, over.allowlist.path_patterns);
    append(base.allowlist.regex_patterns, over.allowlist.regex_patterns);
    append(base.allowlist.stopwords, over.allowlist.stopwords);
    append(base.warnings, over.warnings);
    for (auto& rule : over.rules) {
        const auto it = std::find_if(base.rules.begin(), base.rules.end(),
                                     [&](const Rule& r) { return r.id == rule.id; });
        if (it != base.rules.end()) {
            *it = std::move(rule);
        } else {
            base.rules.push_back(std::move(rule));
        }
    }
}

std::filesystem::path user_config_path() {
    // The XDG spec says relative values must be ignored.
    if (const char* xdg = std::getenv("XDG_CONFIG_HOME"); xdg && *xdg == '/') {
        return std::filesystem::path(xdg) / "sentinel" / "config.toml";
    }
    if (const char* home = std::getenv("HOME"); home && *home == '/') {
        return std::filesystem::path(home) / ".config" / "sentinel" / "config.toml";
    }
    return {};
}

Result<Config> load_effective_config(const std::filesystem::path& repo_root,
                                     const std::filesystem::path& explicit_file) {
    auto base = parse_config(embedded_default_config(), "built-in rules");
    if (!base) return base;
    Config cfg = std::move(base.value());

    std::vector<std::filesystem::path> files;
    std::error_code ec;
    const auto user = user_config_path();
    if (!user.empty() && std::filesystem::exists(user, ec)) files.push_back(user);
    if (!explicit_file.empty()) {
        files.push_back(explicit_file);
    } else if (const auto repo = repo_root / "sentinel.toml"; std::filesystem::exists(repo, ec)) {
        files.push_back(repo);
    }
    for (const auto& file : files) {
        auto layer = load_config_file(file);
        if (!layer) return layer;
        const std::string name = file.string();
        cfg.files.push_back(name);
        for (const auto& key : keys_set(layer.value().settings)) cfg.origins[key] = name;
        merge_config(cfg, std::move(layer.value()));
    }

    for (const auto& id : cfg.settings.disabled_rules) {
        const auto it = std::find_if(cfg.rules.begin(), cfg.rules.end(),
                                     [&](const Rule& r) { return r.id == id; });
        if (it != cfg.rules.end()) {
            cfg.rules.erase(it);
            ++cfg.disabled_count;
        } else {
            cfg.warnings.push_back("disabled_rules: no rule named '" + id + "'");
        }
    }
    return Result<Config>::ok(std::move(cfg));
}

std::string describe_config(const Config& config) {
    const Settings& s = config.settings;
    const FailPolicy policy;
    std::ostringstream out;
    out << "# Effective settings. Command-line flags override them.\n";
    if (config.files.empty()) out << "# No config file found.\n";
    for (const auto& f : config.files) out << "# Config file: " << printable(f) << "\n";
    out << "# Rules: " << config.rules.size() << " active, " << config.disabled_count
        << " disabled\n\n[settings]\n";

    const auto setting = [&](const char* key, const auto& value) {
        const auto it = config.origins.find(key);
        out << key << " = " << toml_text(value) << "  # "
            << (it == config.origins.end() ? "default" : printable(it->second)) << "\n";
    };
    setting("max_file_size_mb",
            s.max_file_size_mb.value_or(static_cast<double>(ScanOptions{}.max_bytes) / 1048576.0));
    setting("workers", static_cast<std::int64_t>(s.workers.value_or(0)));
    setting("redact", s.redact.value_or(true));
    setting("entropy", s.entropy.value_or(true));
    setting("fail_on", std::string(to_string(s.fail_on.value_or(policy.fail_on))));
    setting("min_confidence", s.min_confidence.value_or(policy.min_confidence));
    if (s.baseline) {
        setting("baseline", s.baseline->string());
    } else {
        out << "# baseline is not set\n";
    }
    // Lists add up across files, so no single file is their origin.
    out << "exclude = " << toml_text(s.exclude) << "\n"
        << "disabled_rules = " << toml_text(s.disabled_rules) << "\n\n[allowlist]\n"
        << "paths = " << toml_text(config.allowlist.path_patterns) << "\n"
        << "regexes = " << toml_text(config.allowlist.regex_patterns) << "\n"
        << "stopwords = " << toml_text(config.allowlist.stopwords) << "\n";
    return out.str();
}

}  // namespace sentinel
