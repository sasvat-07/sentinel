#pragma once

#include <cstddef>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "sentinel/core/finding.hpp"
#include "sentinel/core/result.hpp"
#include "sentinel/core/ruleset.hpp"

namespace sentinel {

// Settings a config file may provide. Unset means "leave the lower layer's value".
struct Settings {
    std::optional<double> max_file_size_mb;
    std::optional<int> workers;
    std::optional<bool> redact;
    std::optional<bool> entropy;
    std::optional<Severity> fail_on;
    std::optional<double> min_confidence;
    std::optional<std::filesystem::path> baseline;  // resolved against the config file's directory
    std::vector<std::string> exclude;
    std::vector<std::string> disabled_rules;
};

// One parsed file, or several merged ones.
struct Config {
    Settings settings;
    std::vector<Rule> rules;
    Allowlist allowlist;                // patterns only; compiled by RuleSet::compile
    std::vector<std::string> warnings;  // e.g. unknown keys

    // Filled by load_effective_config, for `sentinel config`.
    std::vector<std::string> files;              // config files used, lowest priority first
    std::map<std::string, std::string> origins;  // setting name -> file that set it
    std::size_t disabled_count = 0;              // rules removed by disabled_rules
};

// TOML text of rules/default.toml, compiled into the binary.
std::string_view embedded_default_config();

// Parse one TOML document. `source` names it in messages; `base_dir` anchors relative paths.
Result<Config> parse_config(std::string_view toml, const std::string& source,
                            const std::filesystem::path& base_dir = {});
Result<Config> load_config_file(const std::filesystem::path& path);

// Apply `over` on top of `base`: set scalars win, a rule with an existing id replaces it, and list
// values (exclude, disabled_rules, allowlists) accumulate.
void merge_config(Config& base, Config over);

// $XDG_CONFIG_HOME/sentinel/config.toml, or ~/.config/sentinel/config.toml. Empty if neither is
// known.
std::filesystem::path user_config_path();

// Merge built-in defaults, the user config, then the repo's sentinel.toml (or `explicit_file`
// instead of it). Missing files are fine, except an explicit one. disabled_rules is applied last.
Result<Config> load_effective_config(const std::filesystem::path& repo_root,
                                     const std::filesystem::path& explicit_file = {});

// The effective settings as a TOML document, with a comment saying where each value came from.
std::string describe_config(const Config& config);

}  // namespace sentinel
