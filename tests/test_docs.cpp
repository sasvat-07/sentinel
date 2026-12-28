#include <catch2/catch_test_macros.hpp>
#include <filesystem>
#include <regex>
#include <set>
#include <string>

#include "sentinel/core/io.hpp"
#include "sentinel/git/subprocess.hpp"

namespace {

std::string read(const std::string& name) {
    const auto text = sentinel::read_small_file(std::filesystem::path(SENTINEL_SOURCE_DIR) / name);
    INFO(name);
    REQUIRE(text.has_value());
    return text.value();
}

}  // namespace

TEST_CASE("Man page and completions cover every option", "[docs][cli]") {
    std::set<std::string> options;
    const std::regex option("--([a-z][a-z-]+)");
    for (const char* command : {"", "scan", "config", "hook", "rules"}) {
        std::vector<std::string> args{SENTINEL_BINARY_PATH};
        if (*command) args.emplace_back(command);
        args.emplace_back("--help");
        const std::string help = sentinel::run_subprocess(args).value().stdout_data;
        for (std::sregex_iterator it(help.begin(), help.end(), option), end; it != end; ++it) {
            options.insert((*it)[1]);
        }
    }
    REQUIRE(options.size() >= 20);

    const std::string man = std::regex_replace(read("man/sentinel.1"), std::regex(R"(\\-)"), "-");
    for (const auto& name : options) {
        INFO(name);
        CHECK(std::regex_search(man, std::regex("--" + name + "\\b(?!-)")));
        for (const char* shell : {"completions/sentinel.bash", "completions/_sentinel"}) {
            CHECK(std::regex_search(read(shell), std::regex("--" + name + "\\b(?!-)")));
        }
        CHECK(std::regex_search(read("completions/sentinel.fish"),
                                std::regex("-l " + name + "\\b(?!-)")));
    }
}

TEST_CASE("Version is the same everywhere", "[docs]") {
    const std::string version = SENTINEL_VERSION;
    REQUIRE(read("man/sentinel.1").find("\"sentinel " + version + "\"") != std::string::npos);
    REQUIRE(read("CHANGELOG.md").find("## " + version + " ") != std::string::npos);
    REQUIRE(read("docs/user-guide.md").find("VERSION=" + version + "\n") != std::string::npos);
}
