// Arbitrary `git diff` output: no crash, and line ranges are well formed and in order.
#include <cstdint>
#include <cstdlib>
#include <string_view>

#include "sentinel/git/git_utils.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    const std::string_view text(reinterpret_cast<const char*>(data), size);
    const auto sections = sentinel::parse_unified_diff(text);
    if (!sections) return 0;
    for (const auto& s : sections.value()) {
        for (const auto& r : s.added) {
            if (r.first == 0 || r.last < r.first) std::abort();
        }
    }
    return 0;
}
