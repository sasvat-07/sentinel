#pragma once

#include <unistd.h>

#include <catch2/catch_test_macros.hpp>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <string>
#include <utility>
#include <vector>

#include "sentinel/git/subprocess.hpp"

// A temporary git repository, isolated from the developer's git and Sentinel config.
struct GitRepo {
    std::filesystem::path base;
    std::filesystem::path path;

    explicit GitRepo(const std::string& tag) {
        namespace fs = std::filesystem;
        base = fs::temp_directory_path() / ("sentinel_git_" + tag + std::to_string(::getpid()));
        fs::remove_all(base);
        path = base / "repo";
        fs::create_directories(path);
        git({"init", "-q", "-b", "main"});
        git({"config", "user.name", "Test"});
        git({"config", "user.email", "test@example.invalid"});
    }
    ~GitRepo() {
        std::error_code ec;
        std::filesystem::remove_all(base, ec);
    }
    GitRepo(const GitRepo&) = delete;
    GitRepo& operator=(const GitRepo&) = delete;

    sentinel::CommandOutput run(std::vector<std::string> args,
                                const std::filesystem::path& cwd = {}) const {
        args.insert(args.begin(), {"env", "-u", "GIT_DIR", "-u", "GIT_INDEX_FILE", "-u",
                                   "GIT_WORK_TREE", "-u", "SKIP", "GIT_CONFIG_GLOBAL=/dev/null",
                                   "GIT_CONFIG_NOSYSTEM=1", "XDG_CONFIG_HOME=" + base.string()});
        auto res = sentinel::run_subprocess(args, cwd.empty() ? path : cwd);
        REQUIRE(res.has_value());
        return std::move(res.value());
    }
    void git(std::vector<std::string> args, const std::filesystem::path& cwd = {}) const {
        args.insert(args.begin(), "git");
        const auto out = run(args, cwd);
        INFO(args[1] << ": " << out.stderr_data);
        REQUIRE(out.exit_code == 0);
    }
    void write(const std::string& file, const std::string& text) const {
        std::filesystem::create_directories((path / file).parent_path());
        std::ofstream(path / file, std::ios::binary) << text;
    }
    // Findings of `sentinel scan --staged` as "file:line".
    std::vector<std::string> staged(std::vector<std::string> extra = {}) const {
        extra.insert(extra.begin(), {SENTINEL_BINARY_PATH, "scan", "--staged", "--format", "json"});
        const auto out = run(extra);
        INFO(out.stderr_data);
        REQUIRE((out.exit_code == 0 || out.exit_code == 1));
        const auto doc = nlohmann::json::parse(out.stdout_data);
        std::vector<std::string> found;
        for (const auto& f : doc["findings"]) {
            found.push_back(f["file"].get<std::string>() + ":" +
                            std::to_string(f["line"].get<int>()));
        }
        REQUIRE((out.exit_code == 1) == !found.empty());
        return found;
    }
};

inline std::string fake_aws_key(char fill) {
    return std::string("AK") + "IA" + fill + "3ZK7MWX2TVB5NRJ";
}
