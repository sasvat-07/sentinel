// Arbitrary TOML: parse, merge, lint and compile the rules, then run them on the same text.
// Covers the config loader and the rule compiler, including hostile user regexes.
#include <cstdint>
#include <string_view>

#include "sentinel/core/config.hpp"
#include "sentinel/core/rules_lint.hpp"
#include "sentinel/core/ruleset.hpp"
#include "sentinel/detector/scanner.hpp"

using namespace sentinel;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::string_view text(reinterpret_cast<const char*>(data), size);
    auto cfg = parse_config(text, "fuzz", "/base");
    if (!cfg) return 0;
    lint_rules(cfg.value().rules);
    Config merged = std::move(parse_config(embedded_default_config(), "built-in").value());
    merged.rules.clear();
    merge_config(merged, std::move(cfg.value()));
    auto rules = RuleSet::compile(std::move(merged.rules), std::move(merged.allowlist));
    if (rules) scan_buffer("a.toml", text, rules.value(), ScanOptions{});
    return 0;
}
