#include <unistd.h>

#include <catch2/catch_test_macros.hpp>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

#include "sentinel/git/subprocess.hpp"

namespace {

namespace fs = std::filesystem;

struct TempDir {
    fs::path path;
    explicit TempDir(const std::string& tag) {
        path =
            fs::temp_directory_path() / ("sentinel_cli_" + tag + "_" + std::to_string(::getpid()));
        fs::remove_all(path);
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

void write_file(const fs::path& p, const std::string& s) {
    fs::create_directories(p.parent_path());
    std::ofstream out(p);
    out << s;
}

}  // namespace

TEST_CASE("CLI exit codes, JSON output, and default redaction", "[cli]") {
    const std::string bin = SENTINEL_BINARY_PATH;

    SECTION("clean directory exits 0") {
        TempDir tmp("clean");
        write_file(tmp.path / "hello.cpp", "int main() { return 0; }\n");
        auto res = sentinel::run_subprocess({bin, "scan", tmp.path.string(), "--format", "json"});
        REQUIRE(res.has_value());
        REQUIRE(res.value().exit_code == 0);
        auto doc = nlohmann::json::parse(res.value().stdout_data);
        REQUIRE(doc["findings"].empty());
        REQUIRE(doc["schema_version"] == "1.0");
    }

    SECTION("findings directory exits 1 and redacts secret by default") {
        TempDir tmp("dirty");
        const std::string aws = std::string("AK") + "IA" + "0123456789ABCDEF";
        write_file(tmp.path / "cfg.py", "key = \"" + aws + "\"\n");

        auto res = sentinel::run_subprocess(
            {bin, "scan", tmp.path.string(), "--format", "json", "--timing", "--workers", "2"});
        REQUIRE(res.has_value());
        REQUIRE(res.value().exit_code == 1);
        // Raw secret must never appear in redacted output.
        REQUIRE(res.value().stdout_data.find(aws) == std::string::npos);
        REQUIRE(res.value().stderr_data.find("timing:") != std::string::npos);

        auto doc = nlohmann::json::parse(res.value().stdout_data);
        REQUIRE(doc["findings"].size() == 1);
        REQUIRE(doc["findings"][0]["rule_id"] == "aws-access-key-id");
        REQUIRE(doc["findings"][0]["secret"] == "AKIA****");
    }

    SECTION("usage errors exit 2, help exits 0") {
        auto bogus = sentinel::run_subprocess({bin, "scan", "--bogus"});
        REQUIRE(bogus.has_value());
        REQUIRE(bogus.value().exit_code == 2);
        auto format = sentinel::run_subprocess({bin, "scan", "--format", "xml"});
        REQUIRE(format.has_value());
        REQUIRE(format.value().exit_code == 2);
        auto none = sentinel::run_subprocess({bin});
        REQUIRE(none.has_value());
        REQUIRE(none.value().exit_code == 2);
        auto help = sentinel::run_subprocess({bin, "scan", "--help"});
        REQUIRE(help.has_value());
        REQUIRE(help.value().exit_code == 0);
    }

    SECTION("JSON is byte-identical across runs and has timings only with --timing") {
        TempDir tmp("stable");
        const std::string aws = std::string("AK") + "IA" + "0123456789ABCDEF";
        write_file(tmp.path / "a.py", "key = \"" + aws + "\"\n");
        const std::vector<std::string> cmd{bin, "scan", tmp.path.string(), "--format", "json"};
        auto first = sentinel::run_subprocess(cmd);
        auto second = sentinel::run_subprocess(cmd);
        REQUIRE(first.has_value());
        REQUIRE(second.has_value());
        REQUIRE(first.value().stdout_data == second.value().stdout_data);
        REQUIRE_FALSE(nlohmann::json::parse(first.value().stdout_data).contains("timings"));

        auto timed = cmd;
        timed.push_back("--timing");
        auto third = sentinel::run_subprocess(timed);
        REQUIRE(third.has_value());
        REQUIRE(nlohmann::json::parse(third.value().stdout_data).contains("timings"));
    }

    SECTION("fingerprint is the same from root, subdirectory, and single-file scans") {
        TempDir tmp("fingerprint");
        auto init = sentinel::run_subprocess({"git", "init", "-q"}, tmp.path);
        REQUIRE(init.has_value());
        REQUIRE(init.value().exit_code == 0);
        const std::string aws = std::string("AK") + "IA" + "0123456789ABCDEF";
        write_file(tmp.path / "src/app/cfg.py", "key = \"" + aws + "\"\n");

        std::vector<std::string> fingerprints;
        for (const char* target : {".", "src", "src/app", "src/app/cfg.py"}) {
            auto res = sentinel::run_subprocess(
                {bin, "scan", (tmp.path / target).string(), "--format", "json"});
            REQUIRE(res.has_value());
            auto doc = nlohmann::json::parse(res.value().stdout_data);
            REQUIRE(doc["findings"].size() == 1);
            REQUIRE(doc["findings"][0]["file"] == "src/app/cfg.py");
            fingerprints.push_back(doc["findings"][0]["fingerprint"]);
        }
        for (const auto& fp : fingerprints) REQUIRE(fp == fingerprints.front());
    }

    SECTION("missing path exits 2") {
        auto res = sentinel::run_subprocess({bin, "scan", "/nonexistent_sentinel_path_xyz"});
        REQUIRE(res.has_value());
        REQUIRE(res.value().exit_code == 2);
    }
}
