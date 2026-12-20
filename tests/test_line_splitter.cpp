#include <catch2/catch_test_macros.hpp>
#include <string>
#include <vector>

#include "sentinel/detector/line_splitter.hpp"

TEST_CASE("Line splitter handles edge cases", "[line_splitter]") {
    SECTION("empty buffer") {
        std::vector<std::pair<std::uint32_t, std::string>> lines;
        sentinel::for_each_line("", [&](const sentinel::LineSlice& l) {
            lines.emplace_back(l.line_no, std::string(l.text));
        });
        REQUIRE(lines.empty());
    }

    SECTION("only newlines") {
        std::vector<std::pair<std::uint32_t, std::string>> lines;
        sentinel::for_each_line("\n\n\n", [&](const sentinel::LineSlice& l) {
            lines.emplace_back(l.line_no, std::string(l.text));
        });
        REQUIRE(lines.size() == 3);
        REQUIRE(lines[0].first == 1);
        REQUIRE(lines[0].second.empty());
        REQUIRE(lines[2].first == 3);
    }

    SECTION("CRLF stripping") {
        std::vector<std::pair<std::uint32_t, std::string>> lines;
        sentinel::for_each_line("alpha\r\nbeta\r\ngamma\r", [&](const sentinel::LineSlice& l) {
            lines.emplace_back(l.line_no, std::string(l.text));
        });
        REQUIRE(lines.size() == 3);
        REQUIRE(lines[0].second == "alpha");
        REQUIRE(lines[1].second == "beta");
        REQUIRE(lines[2].second == "gamma");
    }

    SECTION("no trailing newline") {
        std::vector<std::pair<std::uint32_t, std::string>> lines;
        sentinel::for_each_line("first\nsecond", [&](const sentinel::LineSlice& l) {
            lines.emplace_back(l.line_no, std::string(l.text));
        });
        REQUIRE(lines.size() == 2);
        REQUIRE(lines[0].second == "first");
        REQUIRE(lines[1].second == "second");
    }
}

TEST_CASE("Overlapping window splitter", "[line_splitter]") {
    std::string line(100, 'x');
    std::vector<std::pair<std::size_t, std::size_t>> windows;
    sentinel::for_each_window(line, 40, 10, [&](const sentinel::WindowSlice& w) {
        windows.emplace_back(w.byte_offset, w.text.size());
    });
    REQUIRE(windows.size() == 3);
    REQUIRE(windows[0] == std::pair<std::size_t, std::size_t>{0, 40});
    REQUIRE(windows[1] == std::pair<std::size_t, std::size_t>{30, 40});
    REQUIRE(windows[2] == std::pair<std::size_t, std::size_t>{60, 40});
}
