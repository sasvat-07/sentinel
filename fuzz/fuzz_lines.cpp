// The line splitter must return every byte once, in order, with correct line numbers.
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>

#include "sentinel/detector/line_splitter.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size < 2) return 0;
    const std::size_t max_line = data[0] % 40;
    const std::size_t overlap = data[1] % 40;
    const std::string_view text(reinterpret_cast<const char*>(data) + 2, size - 2);

    const char* expected = text.data();
    std::uint32_t line_no = 0;
    sentinel::for_each_line(text, [&](const sentinel::LineSlice& line) {
        if (line.text.data() != expected || line.line_no != ++line_no) std::abort();
        if (line.text.find('\n') != std::string_view::npos) std::abort();
        expected += line.text.size();
        if (expected < text.data() + text.size() && *expected == '\r') ++expected;
        if (expected < text.data() + text.size() && *expected++ != '\n') std::abort();

        // Windows cover the line without gaps.
        std::size_t covered = 0;
        sentinel::for_each_window(line.text, max_line, overlap,
                                  [&](const sentinel::WindowSlice& w) {
                                      if (w.byte_offset > covered) std::abort();
                                      if (w.text.data() != line.text.data() + w.byte_offset)
                                          std::abort();
                                      covered = w.byte_offset + w.text.size();
                                  });
        if (covered != line.text.size()) std::abort();
    });
    if (expected != text.data() + text.size()) std::abort();
    return 0;
}
