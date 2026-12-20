#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace sentinel {

struct LineSlice {
    std::string_view text;
    std::uint32_t line_no = 1;  // 1-based line number
};

struct WindowSlice {
    std::string_view text;
    std::size_t byte_offset = 0;  // 0-based byte offset within the line
};

// Zero-copy line iterator using memchr and stripping trailing '\r'.
template <typename Callback>
void for_each_line(std::string_view content, Callback&& cb) {
    const char* p = content.data();
    const char* end = p + content.size();
    std::uint32_t line_no = 1;

    while (p < end) {
        const std::size_t remaining = static_cast<std::size_t>(end - p);
        const char* nl = static_cast<const char*>(__builtin_memchr(p, '\n', remaining));
        std::size_t len = nl ? static_cast<std::size_t>(nl - p) : remaining;
        if (len > 0 && p[len - 1] == '\r') {
            --len;
        }
        cb(LineSlice{std::string_view(p, len), line_no});
        ++line_no;
        if (!nl) break;
        p = nl + 1;
    }
}

// Split a line into overlapping windows when line.size() > max_line.
template <typename Callback>
void for_each_window(std::string_view line, std::size_t max_line, std::size_t overlap,
                     Callback&& cb) {
    if (line.size() <= max_line || max_line == 0) {
        cb(WindowSlice{line, 0});
        return;
    }
    const std::size_t step = (overlap < max_line) ? (max_line - overlap) : max_line;
    std::size_t offset = 0;
    while (offset < line.size()) {
        const std::size_t len =
            (line.size() - offset < max_line) ? (line.size() - offset) : max_line;
        cb(WindowSlice{line.substr(offset, len), offset});
        if (offset + len >= line.size()) break;
        offset += step;
    }
}

}  // namespace sentinel
