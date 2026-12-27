#include "sentinel/core/rules_lint.hpp"

#include <algorithm>
#include <string_view>

#include "sentinel/core/ruleset.hpp"
#include "sentinel/detector/scanner.hpp"

namespace sentinel {
namespace {

bool is_kebab_case(std::string_view id) {
    return !id.empty() && id.front() != '-' && id.back() != '-' &&
           id.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-") == std::string_view::npos;
}

bool has_upper(std::string_view s) {
    return std::any_of(s.begin(), s.end(), [](char c) { return c >= 'A' && c <= 'Z'; });
}

}  // namespace

std::vector<std::string> lint_rules(const std::vector<Rule>& rules) {
    std::vector<std::string> problems;
    for (const auto& r : rules) {
        const auto report = [&](const std::string& what) {
            problems.push_back("rule '" + r.id + "': " + what);
        };
        if (!is_kebab_case(r.id)) report("id must be lowercase words joined by '-'");
        if (r.description.empty()) report("missing description");
        if (r.keywords.empty()) report("no keywords, so its regex runs on every line");
        for (const auto& kw : r.keywords) {
            if (kw.size() < 2) report("keyword '" + kw + "' is too short to filter anything");
            if (has_upper(kw)) report("keyword '" + kw + "' must be lowercase");
        }

        // Compiling alone checks the regex, secret_group and allowlist patterns.
        Rule bare = r;
        bare.keywords.clear();
        auto compiled = RuleSet::compile({bare});
        if (!compiled) {
            problems.push_back(compiled.error().message);
            continue;
        }
        ScanOptions opt;
        opt.enable_entropy_pass = false;
        if (!scan_buffer("lint", " \n", compiled.value(), opt).empty()) {
            report("regex matches blank text");
        }
    }
    return problems;
}

}  // namespace sentinel
