#pragma once

#include <cstdint>
#include <filesystem>
#include <string>

#include "sentinel/core/result.hpp"

namespace sentinel {

// Read a regular file into caller-owned reusable buffer `out`.
// Fails gracefully if the file cannot be opened or exceeds `max_bytes`.
// Returns Result<bool>: true if read, false if skipped (binary, or grew beyond max_bytes),
// or Error on I/O / permission failure.
Result<bool> read_file_into(const std::filesystem::path& path, std::uint64_t max_bytes,
                            std::string& out);

}  // namespace sentinel
