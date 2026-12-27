#include <unistd.h>

#include <catch2/catch_test_macros.hpp>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

#include "sentinel/core/baseline.hpp"
#include "sentinel/git/subprocess.hpp"

namespace fs = std::filesystem;

namespace {

struct TempDir {
    fs::path path;
    explicit TempDir(const std::string& tag)
        : path(fs::temp_directory_path() / ("sentinel_bl_" + tag + std::to_string(::getpid()))) {
        fs::remove_all(path);
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

void write(const fs::path& p, const std::string& s) {
    std::ofstream(p) << s;
}

std::string aws(char fill) {
    return std::string("AK") + "IA" + fill + "3ZK7MWX2TVB5NRJ";
}

}  // namespace

TEST_CASE("Baseline rejects malformed files", "[baseline]") {
    const TempDir tmp("bad");
    const auto p = tmp.path / "b.json";
    REQUIRE_FALSE(sentinel::load_baseline(p).has_value());
    for (const char* text :
         {"", "[]", "{}", R"({"version":2,"results":[]})", R"({"version":1})",
          R"({"version":1,"results":[1]})", R"({"version":1,"results":[{"fingerprint":"abc"}]})"}) {
        write(p, text);
        INFO(text);
        REQUIRE_FALSE(sentinel::load_baseline(p).has_value());
    }
    write(p, R"({"version":1,"results":[]})");
    REQUIRE(sentinel::load_baseline(p).has_value());
}

TEST_CASE("Baseline workflow: only new secrets are reported", "[baseline][cli]") {
    const TempDir tmp("flow");
    const auto src = tmp.path / "a.py";
    const auto base = tmp.path / "baseline.json";
    write(src, "k = \"" + aws('B') + "\"\n");
    const auto scan = [&](std::vector<std::string> extra) {
        std::vector<std::string> cmd{SENTINEL_BINARY_PATH, "scan", tmp.path.string(), "--format",
                                     "json"};
        cmd.insert(cmd.end(), extra.begin(), extra.end());
        auto res = sentinel::run_subprocess(cmd);
        REQUIRE(res.has_value());
        return res.value();
    };

    REQUIRE(scan({"--baseline-write", base.string()}).exit_code == 0);
    std::ifstream in(base);
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    REQUIRE(text.find(aws('B')) == std::string::npos);
    REQUIRE(text.find("\"line\"") == std::string::npos);

    // Known secret suppressed, even after it moves; the baseline file itself is not flagged.
    write(src, "\n\n\nk = \"" + aws('B') + "\"\n");
    auto res = scan({"--baseline", base.string()});
    REQUIRE(res.exit_code == 0);
    REQUIRE(nlohmann::json::parse(res.stdout_data)["stats"]["baseline_suppressed"] == 1);

    // A new secret in the same file is still reported.
    write(src, "k = \"" + aws('B') + "\"\nn = \"" + aws('C') + "\"\n");
    res = scan({"--baseline", base.string()});
    REQUIRE(res.exit_code == 1);
    REQUIRE(nlohmann::json::parse(res.stdout_data)["findings"].size() == 1);

    // Baseline named in the config file, relative to it.
    write(tmp.path / "sentinel.toml", "[settings]\nbaseline = \"baseline.json\"\n");
    write(src, "k = \"" + aws('B') + "\"\n");
    REQUIRE(scan({}).exit_code == 0);

    // A missing baseline is an error, never "nothing known".
    REQUIRE(scan({"--baseline", (tmp.path / "nope.json").string()}).exit_code == 2);
}
