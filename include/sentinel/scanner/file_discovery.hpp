#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string_view>
#include <vector>

#include "sentinel/core/finding.hpp"
#include "sentinel/core/result.hpp"

namespace sentinel {

struct DiscoveryResult {
    std::vector<FileTask> tasks;
    std::vector<ScanError> errors;
    std::vector<std::string> notes;  // worth telling the user, but not errors
    std::uint64_t files_discovered = 0;
    std::uint64_t files_skipped = 0;
    bool used_git = false;
};

// Check whether a file extension is a known binary/archive/media format.
bool has_binary_extension(std::string_view path);

// Check a repo-relative path against the extra exclude patterns.
bool is_path_excluded(std::string_view display_path, const ScanOptions& opt);

// Check whether the first 8 KiB of a buffer contain a NUL byte.
bool buffer_looks_binary(std::string_view content);

// Check whether a path looks binary (known extension or NUL byte in first 8 KiB).
bool file_looks_binary(const std::filesystem::path& path);

// Root of the git work tree containing `path` (a file or directory), or nullopt.
std::optional<std::filesystem::path> find_repo_root(const std::filesystem::path& path);

// Discover scannable files under target_path (directory or single file).
// Uses `git ls-files -z --cached --others --exclude-standard` inside git repos,
// otherwise walks with std::filesystem honoring `.sentinelignore` and built-in excludes.
Result<DiscoveryResult> discover_files(const std::filesystem::path& target_path,
                                       const ScanOptions& opt);

}  // namespace sentinel
