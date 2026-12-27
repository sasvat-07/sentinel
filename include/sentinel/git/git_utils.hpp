#pragma once

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "sentinel/core/finding.hpp"
#include "sentinel/core/result.hpp"
#include "sentinel/scanner/file_discovery.hpp"

namespace sentinel {

// One file section of a unified diff, identified by its blob ids ("index <old>..<new>").
struct DiffSection {
    std::string old_blob;
    std::string new_blob;
    std::vector<LineRange> added;  // line numbers in the new version
};

// Parse `git diff` output produced with --full-index. Hunk line counts are honored, so file content
// that looks like a diff header is never misread.
Result<std::vector<DiffSection>> parse_unified_diff(std::string_view diff);

// Collect the files staged for commit as in-memory tasks holding the index version, restricted to
// added lines. Applies the same size, binary and exclude filters as discover_files.
Result<DiscoveryResult> discover_staged(const std::filesystem::path& repo_root,
                                        const ScanOptions& opt);

}  // namespace sentinel
