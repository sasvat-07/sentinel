#include <unistd.h>

#include <catch2/catch_test_macros.hpp>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <string>

#include "sentinel/core/config.hpp"
#include "sentinel/git/subprocess.hpp"

namespace fs = std::filesystem;
using sentinel::parse_config;

namespace {

void require_error(const std::string& toml, const std::string& expected) {
    const auto res = parse_config(toml, "t.toml");
    REQUIRE_FALSE(res.has_value());
    INFO(res.error().message);
    REQUIRE(res.error().message.find("t.toml") != std::string::npos);
    REQUIRE(res.error().message.find(expected) != std::string::npos);
}

}  // namespace

TEST_CASE("Embedded default config is valid", "[config]") {
    const auto cfg = parse_config(sentinel::embedded_default_config(), "built-in");
    REQUIRE(cfg.has_value());
    REQUIRE(cfg.value().warnings.empty());
    REQUIRE(cfg.value().rules.size() >= 3);
}

TEST_CASE("Config parsing and validation", "[config]") {
    const auto ok = parse_config(R"(
[settings]
max_file_size_mb = 2
workers = 3
redact = false
baseline = "b.json"
typo_key = 1
[[rules]]
id = "r1"
regex = 'x(y)'
secret_group = 1
severity = "low"
[allowlist]
paths = ['^vendor/']
)",
                                 "t.toml", "/repo");
    REQUIRE(ok.has_value());
    const auto& cfg = ok.value();
    REQUIRE(cfg.settings.max_file_size_mb == 2.0);
    REQUIRE(cfg.settings.workers == 3);
    REQUIRE(cfg.settings.redact == false);
    REQUIRE(cfg.settings.baseline == fs::path("/repo/b.json"));
    REQUIRE(cfg.rules.at(0).severity == sentinel::Severity::Low);
    REQUIRE(cfg.warnings.size() == 1);
    REQUIRE(cfg.warnings[0].find("typo_key") != std::string::npos);

    require_error("[settings]\nworkers = \"two\"\n", "workers");
    require_error("[settings]\nworkers = -1\n", "workers");
    require_error("[settings]\nmax_file_size_mb = nan\n", "max_file_size_mb");
    require_error("[[rules]]\nregex = 'x'\n", "missing 'id'");
    require_error("[[rules]]\nid = 'a'\n", "rule 'a'");
    require_error("[[rules]]\nid = 'a'\nregex = 'x'\nseverity = 'huge'\n", "huge");
    require_error("[[rules]]\nid='a'\nregex='x'\n[[rules]]\nid='a'\nregex='y'\n", "duplicate");
    require_error("rules = 3\n", "rules");
    require_error("[settings\n", "t.toml:1");
}

TEST_CASE("Malformed table headers are errors, not crashes", "[config]") {
    // toml++ 3.4.0 had undefined behaviour for these and for some non-ASCII characters.
    for (const char* bad : {"[>", "[[>", "[ >]", "[=", "[|]", "[]", "\xef\xb3\xbf"}) {
        INFO(bad);
        REQUIRE_FALSE(sentinel::parse_config(bad, "t").has_value());
    }
}

TEST_CASE("Later config layers override earlier ones", "[config]") {
    auto base = parse_config(
        "[settings]\nworkers=1\nredact=true\nexclude=['a']\n[[rules]]\nid='r'\nregex='old'\n", "a");
    auto over = parse_config(
        "[settings]\nworkers=2\nexclude=['b']\n[[rules]]\nid='r'\nregex='new'\n"
        "[[rules]]\nid='s'\nregex='s'\n",
        "b");
    sentinel::Config cfg = std::move(base.value());
    sentinel::merge_config(cfg, std::move(over.value()));
    REQUIRE(cfg.settings.workers == 2);
    REQUIRE(cfg.settings.redact == true);
    REQUIRE(cfg.settings.exclude == std::vector<std::string>{"a", "b"});
    REQUIRE(cfg.rules.size() == 2);
    REQUIRE(cfg.rules[0].regex == "new");
}

TEST_CASE("CLI honors config files and their precedence", "[config][cli]") {
    const fs::path dir = fs::temp_directory_path() / ("sentinel_cfg_" + std::to_string(::getpid()));
    fs::remove_all(dir);
    fs::create_directories(dir / "repo/sub");
    fs::create_directories(dir / "xdg/sentinel");
    const auto write = [](const fs::path& p, const std::string& s) { std::ofstream(p) << s; };
    const auto git = sentinel::run_subprocess({"git", "init", "-q"}, dir / "repo");
    REQUIRE(git.value().exit_code == 0);
    write(dir / "repo/sub/a.txt", "MYTOK_alpha\n");

    const auto scan = [&](std::vector<std::string> extra) {
        std::vector<std::string> cmd{"env", "XDG_CONFIG_HOME=" + (dir / "xdg").string(),
                                     SENTINEL_BINARY_PATH, "scan", (dir / "repo/sub").string()};
        cmd.insert(cmd.end(), extra.begin(), extra.end());
        auto res = sentinel::run_subprocess(cmd);
        REQUIRE(res.has_value());
        return res.value();
    };

    REQUIRE(scan({}).exit_code == 0);

    // User config adds a rule; it applies everywhere.
    write(dir / "xdg/sentinel/config.toml",
          "[settings]\nworkers=2\n[[rules]]\nid='mine'\nregex='MYTOK_[a-z]+'\nseverity='medium'\n");
    auto res = scan({"--format", "json"});
    REQUIRE(res.exit_code == 1);
    REQUIRE(nlohmann::json::parse(res.stdout_data)["findings"][0]["severity"] == "medium");

    // Repo config is found from a subdirectory and overrides the user's.
    write(dir / "repo/sentinel.toml",
          "[settings]\nworkers=3\n[[rules]]\nid='mine'\nregex='MYTOK_[a-z]+'\nseverity='high'\n");
    res = scan({"--format", "json", "--verbose"});
    REQUIRE(nlohmann::json::parse(res.stdout_data)["findings"][0]["severity"] == "high");
    REQUIRE(res.stderr_data.find("requested_workers=3") != std::string::npos);
    REQUIRE(scan({"--verbose", "-j", "5"}).stderr_data.find("requested_workers=5") !=
            std::string::npos);

    // An explicit file replaces the repo config.
    write(dir / "other.toml", "[settings]\ndisabled_rules=['mine']\n");
    REQUIRE(scan({"--config", (dir / "other.toml").string()}).exit_code == 0);
    REQUIRE(scan({"--config", (dir / "missing.toml").string()}).exit_code == 2);

    // `sentinel config` shows each value with the file that set it, as valid TOML.
    const auto shown =
        sentinel::run_subprocess({"env", "XDG_CONFIG_HOME=" + (dir / "xdg").string(),
                                  SENTINEL_BINARY_PATH, "config", (dir / "repo/sub").string()});
    REQUIRE(shown.value().exit_code == 0);
    const std::string& text = shown.value().stdout_data;
    REQUIRE(text.find("workers = 3  # " + (dir / "repo/sentinel.toml").string()) !=
            std::string::npos);
    REQUIRE(text.find("redact = true  # default") != std::string::npos);
    const auto reparsed = parse_config(text, "shown");
    REQUIRE(reparsed.has_value());
    REQUIRE(reparsed.value().warnings.empty());
    REQUIRE(reparsed.value().settings.workers == 3);

    // A bad regex fails at load time and names the rule.
    write(dir / "repo/sentinel.toml", "[[rules]]\nid='broken'\nregex='(x'\n");
    res = scan({});
    REQUIRE(res.exit_code == 2);
    REQUIRE(res.stderr_data.find("broken") != std::string::npos);

    fs::remove_all(dir);
}
