#pragma once

#include <cstddef>
#include <filesystem>
#include <string>
#include <unordered_map>
#include <vector>

#include "sentinel/core/finding.hpp"
#include "sentinel/core/result.hpp"

namespace sentinel {

// Known findings to ignore, identified only by fingerprint: sha256(rule | file | secret).
// The file never holds the secret or a line number, so unrelated edits do not invalidate it.
struct Baseline {
    // hex fingerprint (without the "sha256:" prefix) -> "file (rule)", for messages only
    std::unordered_map<std::string, std::string> entries;
};

Result<Baseline> load_baseline(const std::filesystem::path& path);

// Replaces `path` atomically. Entries are sorted and unique, so diffs stay small.
Result<void> write_baseline(const std::filesystem::path& path,
                            const std::vector<Finding>& findings);

// Remove known findings; returns how many were removed.
std::size_t apply_baseline(std::vector<Finding>& findings, const Baseline& baseline);

// Entries that match none of `findings`: the secret was removed, or the file was renamed.
// Only meaningful for unfiltered findings of a full scan. Sorted.
std::vector<std::string> stale_entries(const std::vector<Finding>& findings,
                                       const Baseline& baseline);

}  // namespace sentinel
