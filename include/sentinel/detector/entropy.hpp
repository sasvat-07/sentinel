#pragma once

#include <string_view>

namespace sentinel {

// Compute Shannon entropy (bits per symbol) over observed byte frequencies.
// Returns 0.0 for empty or single-symbol inputs.
double shannon_entropy(std::string_view data);

}  // namespace sentinel
