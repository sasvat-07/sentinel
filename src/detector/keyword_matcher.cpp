#include "sentinel/detector/keyword_matcher.hpp"

#include <algorithm>
#include <cstddef>
#include <utility>

namespace sentinel {

KeywordMatcher::KeywordMatcher(const std::vector<std::vector<std::string>>& groups) {
    for (const auto& group : groups) {
        for (const auto& keyword : group) {
            for (const char c : keyword) {
                auto& cls = byte_class_[static_cast<unsigned char>(c)];
                if (cls == 0) cls = static_cast<std::uint16_t>(classes_++);
            }
        }
    }
    for (unsigned char c = 'A'; c <= 'Z'; ++c) byte_class_[c] = byte_class_[c - 'A' + 'a'];

    // Trie. State 0 is the root, and doubles as "no edge" while building.
    const auto add_state = [&] {
        next_.resize(next_.size() + classes_, 0);
        output_.emplace_back();
        return static_cast<std::uint32_t>(output_.size() - 1);
    };
    add_state();
    for (std::uint32_t g = 0; g < groups.size(); ++g) {
        for (const auto& keyword : groups[g]) {
            if (keyword.empty()) continue;
            std::uint32_t state = 0;
            for (const char c : keyword) {
                const std::size_t edge =
                    std::size_t{state} * classes_ + byte_class_[static_cast<unsigned char>(c)];
                if (next_[edge] == 0) {
                    const std::uint32_t created = add_state();
                    next_[edge] = created;
                }
                state = next_[edge];
            }
            output_[state].push_back(g);
        }
    }

    // Breadth-first: fill missing edges through failure links, giving one lookup per byte.
    std::vector<std::uint32_t> fail(output_.size(), 0);
    std::vector<std::uint32_t> queue;
    for (std::uint32_t c = 0; c < classes_; ++c) {
        if (next_[c] != 0) queue.push_back(next_[c]);
    }
    for (std::size_t head = 0; head < queue.size(); ++head) {
        const std::uint32_t state = queue[head];
        const auto& inherited = output_[fail[state]];
        output_[state].insert(output_[state].end(), inherited.begin(), inherited.end());
        for (std::uint32_t c = 0; c < classes_; ++c) {
            auto& target = next_[std::size_t{state} * classes_ + c];
            const std::uint32_t fallback = next_[std::size_t{fail[state]} * classes_ + c];
            if (target != 0) {
                fail[target] = fallback;
                queue.push_back(target);
            } else {
                target = fallback;
            }
        }
    }

    // Renumber: states without output first, then those with output.
    const auto count = static_cast<std::uint32_t>(output_.size());
    std::vector<std::uint32_t> row(count);
    std::uint32_t used = 0;
    for (const bool with_output : {false, true}) {
        if (with_output) first_output_ = used;
        for (std::uint32_t s = 0; s < count; ++s) {
            if (output_[s].empty() == with_output) continue;
            row[s] = used;
            used += classes_;
        }
    }
    std::vector<std::uint32_t> next(next_.size());
    std::vector<std::vector<std::uint32_t>> output((used - first_output_) / classes_);
    for (std::uint32_t s = 0; s < count; ++s) {
        for (std::uint32_t c = 0; c < classes_; ++c) {
            next[row[s] + c] = row[next_[std::size_t{s} * classes_ + c]];
        }
        if (row[s] < first_output_) continue;
        auto& out = output[(row[s] - first_output_) / classes_];
        out = std::move(output_[s]);
        std::sort(out.begin(), out.end());
        out.erase(std::unique(out.begin(), out.end()), out.end());
    }
    next_ = std::move(next);
    output_ = std::move(output);
}

bool KeywordMatcher::match(std::string_view text, std::vector<std::uint8_t>& hits) const {
    if (output_.empty()) return false;
    bool any = false;
    const std::uint32_t* const next = next_.data();
    std::uint32_t row = 0;  // the root never has output, so it is always row 0
    for (const char c : text) {
        row = next[row + byte_class_[static_cast<unsigned char>(c)]];
        if (row >= first_output_) {
            for (const std::uint32_t g : output_[(row - first_output_) / classes_]) hits[g] = 1;
            any = true;
        }
    }
    return any;
}

}  // namespace sentinel
