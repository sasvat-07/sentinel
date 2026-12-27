#pragma once

#include <string>

#include "sentinel/core/finding.hpp"
#include "sentinel/core/ruleset.hpp"

namespace sentinel {

// SARIF 2.1.0. Never contains secret text, not even redacted: results carry fingerprints only.
std::string format_sarif_report(const ScanResult& result, const RuleSet& rules);

}  // namespace sentinel
