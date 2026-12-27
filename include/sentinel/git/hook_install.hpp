#pragma once

#include <filesystem>
#include <string>

#include "sentinel/core/result.hpp"

namespace sentinel {

// Add Sentinel's marked block to the pre-commit hook of the repository containing `dir`, creating
// the hook if needed. Existing shell hooks keep their content; anything else is refused.
// Reinstalling refreshes the block. Returns the hook path.
Result<std::filesystem::path> install_hook(const std::filesystem::path& dir,
                                           const std::filesystem::path& sentinel_binary);

// Remove only Sentinel's block, and the hook file if nothing else is left in it.
// Returns the hook path, or an empty path if no block was installed.
Result<std::filesystem::path> remove_hook(const std::filesystem::path& dir);

}  // namespace sentinel
