#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>

namespace sentinel {

// Pure, stateless SHA-256 implementation (FIPS 180-4, public-domain algorithm).
std::array<std::uint8_t, 32> sha256_bytes(std::string_view input);
std::string sha256_hex(std::string_view input);

// Compute stable finding fingerprint: sha256(rule_id | file | secret)
std::string compute_fingerprint(std::string_view rule_id, std::string_view file,
                                std::string_view secret);

}  // namespace sentinel
