#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

#include "sentinel/core/result.hpp"

namespace sentinel {

// Scanned repositories are untrusted: control bytes in a file name could drive the terminal or fake
// a line of output. Replaces them with \xNN.
std::string printable(std::string_view text);

// Read a whole configuration-sized file. Anything but a regular file or /dev/null is refused,
// because a repository can contain a named pipe or a link to /dev/zero. Error::code holds errno if
// opening failed.
Result<std::string> read_small_file(const std::filesystem::path& path,
                                    std::uint64_t max_bytes = 64ULL * 1024 * 1024);

}  // namespace sentinel
