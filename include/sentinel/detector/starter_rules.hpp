#pragma once

#include <vector>

#include "sentinel/core/finding.hpp"
#include "sentinel/core/ruleset.hpp"

namespace sentinel {

// Built-in rules and allowlist from rules/default.toml.
std::vector<Rule> starter_rules();
Allowlist default_allowlist();

}  // namespace sentinel
