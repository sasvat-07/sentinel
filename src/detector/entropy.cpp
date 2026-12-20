#include "sentinel/detector/entropy.hpp"

#include <array>
#include <cmath>
#include <cstdint>
#include <string_view>

namespace sentinel {

double shannon_entropy(std::string_view data) {
    if (data.empty()) return 0.0;

    std::array<std::uint64_t, 256> counts{};
    for (unsigned char c : data) {
        ++counts[c];
    }

    const double inv_n = 1.0 / static_cast<double>(data.size());
    double entropy = 0.0;
    for (std::uint64_t count : counts) {
        if (count == 0) continue;
        const double p = static_cast<double>(count) * inv_n;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

}  // namespace sentinel
