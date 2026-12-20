#pragma once

#include <string>
#include <string_view>
#include <vector>

#include "sentinel/core/finding.hpp"
#include "sentinel/core/ruleset.hpp"

namespace sentinel {

// Pure, thread-safe buffer scanner (allocates local regex scratch per call).
std::vector<Finding> scan_buffer(std::string_view path, std::string_view content,
                                 const RuleSet& rules, const ScanOptions& opt);

// Zero-allocation-reuse overload for OpenMP workers (caller owns scratch).
std::vector<Finding> scan_buffer(std::string_view path, std::string_view content,
                                 const RuleSet& rules, const ScanOptions& opt,
                                 ScanScratch& scratch);

// Redact a secret showing only the first `visible_chars` characters (default 4).
std::string redact_secret(std::string_view secret, std::size_t visible_chars = 4);

}  // namespace sentinel
