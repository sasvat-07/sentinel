#pragma once

#include <string>
#include <vector>

#include "sentinel/core/finding.hpp"

namespace sentinel {

// Problems in rules that already parsed: bad ids, uppercase or missing keywords, missing
// descriptions, regexes that do not compile or match the empty string. Empty means clean.
std::vector<std::string> lint_rules(const std::vector<Rule>& rules);

}  // namespace sentinel
