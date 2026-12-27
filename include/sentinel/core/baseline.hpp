#pragma once

#include <cstddef>
#include <filesystem>
#include <string>
#include <unordered_set>
#include <vector>

#include "sentinel/core/finding.hpp"
#include "sentinel/core/result.hpp"

namespace sentinel {

// Known findings to ignore, identified only by fingerprint: sha256(rule | file | secret).
// The file never holds the secret or a line number, so unrelated edits do not invalidate it.
struct Baseline {
    std::unordered_set<std::string> fingerprints;  // hex, without the "sha256:" prefix
};

Result<Baseline> load_baseline(const std::filesystem::path& path);

// Replaces `path` atomically. Entries are sorted and unique, so diffs stay small.
Result<void> write_baseline(const std::filesystem::path& path,
                            const std::vector<Finding>& findings);

// Remove known findings; returns how many were removed.
std::size_t apply_baseline(std::vector<Finding>& findings, const Baseline& baseline);

}  // namespace sentinel
