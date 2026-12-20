#pragma once

#include <vector>

#include "sentinel/core/finding.hpp"
#include "sentinel/core/ruleset.hpp"

namespace sentinel {

// Phase 1 starter rules:
// 1. AWS access key ID (AKIA/ASIA + 16 uppercase alphanumeric)
// 2. GitHub token prefix (ghp_/gho_/ghu_/ghs_/ghr_ + 36 alphanumeric, or github_pat_...)
// 3. PEM private key header (BEGIN ... PRIVATE KEY)
std::vector<Rule> starter_rules();
Allowlist default_allowlist();

}  // namespace sentinel
