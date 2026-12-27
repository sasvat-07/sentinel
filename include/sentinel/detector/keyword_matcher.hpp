#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace sentinel {

// Aho-Corasick automaton that finds which keyword groups (rules) occur in a text in one pass,
// ignoring ASCII case. Immutable after construction, so all threads share one instance.
class KeywordMatcher {
   public:
    KeywordMatcher() = default;
    // groups[i] holds the lowercase keywords of group i. Empty keywords are ignored.
    explicit KeywordMatcher(const std::vector<std::vector<std::string>>& groups);

    // Set hits[i] to 1 for every group with a keyword in `text`; other entries are untouched.
    // `hits` must have one entry per group. Returns whether anything matched.
    bool match(std::string_view text, std::vector<std::uint8_t>& hits) const;

   private:
    std::array<std::uint16_t, 256> byte_class_{};  // 0 = byte occurs in no keyword
    std::uint32_t classes_ = 1;
    std::vector<std::uint32_t> next_;                 // state * classes_ + class -> state
    std::vector<std::vector<std::uint32_t>> output_;  // state -> groups that end here
    std::vector<std::uint8_t> has_output_;
};

}  // namespace sentinel
