#include <sys/stat.h>

#include <catch2/catch_test_macros.hpp>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

#include "git_repo.hpp"

namespace fs = std::filesystem;

namespace {

int scan(const GitRepo& repo, std::vector<std::string> extra, std::string* out = nullptr,
         std::string* err = nullptr) {
    extra.insert(extra.begin(), {SENTINEL_BINARY_PATH, "scan", "."});
    const auto res = repo.run(extra);
    if (out) *out = res.stdout_data;
    if (err) *err = res.stderr_data;
    return res.exit_code;
}

}  // namespace

TEST_CASE("Fail policy decides the exit code", "[policy][cli]") {
    const GitRepo repo("policy");
    repo.write("a.py", "password = \"q8Zk2LmX0pVw\"\n");  // medium, 0.7
    REQUIRE(scan(repo, {}) == 1);
    REQUIRE(scan(repo, {"--fail-on", "high"}) == 0);
    REQUIRE(scan(repo, {"--min-confidence", "0.8"}) == 0);
    REQUIRE(scan(repo, {"--fail-on", "urgent"}) == 2);

    repo.write("sentinel.toml", "[settings]\nfail_on = \"high\"\n");
    REQUIRE(scan(repo, {}) == 0);
    REQUIRE(scan(repo, {"--fail-on", "low"}) == 1);
    repo.write("sentinel.toml", "[settings]\nmin_confidence = 7\n");
    REQUIRE(scan(repo, {}) == 2);
    fs::remove(repo.path / "sentinel.toml");

    // Unlikely matches are shown but do not fail the scan.
    repo.write("a.py", "password = \"changeme\"\n");
    std::string out;
    REQUIRE(scan(repo, {}, &out) == 0);
    REQUIRE(out.find("NOT BLOCKING (1)") != std::string::npos);
}

TEST_CASE("Reports: private files, SARIF without secrets, odd bytes", "[policy][cli]") {
    const GitRepo repo("reports");
    const std::string key = fake_aws_key('H');
    repo.write("dir/we ird\x1b[31m\xff.py", "k = \"" + key + "\"\n");
    const auto file = repo.base / "out.sarif";

    std::ofstream(file) << "old";
    ::chmod(file.c_str(), 0644);
    std::string err;
    REQUIRE(scan(repo, {"--format", "sarif", "--output", file.string()}, nullptr, &err) == 1);
    REQUIRE(err.find("do not commit") != std::string::npos);
    struct stat st{};
    REQUIRE(::stat(file.c_str(), &st) == 0);
    REQUIRE((st.st_mode & 0777) == 0600);

    std::ifstream in(file);
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    REQUIRE(text.find(key) == std::string::npos);
    REQUIRE(text.find("AKIA") == std::string::npos);
    const auto doc = nlohmann::json::parse(text);
    const auto& result = doc["runs"][0]["results"][0];
    REQUIRE(result["ruleId"] == "aws-access-key-id");
    REQUIRE(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] ==
            "dir/we%20ird%1B%5B31m%FF.py");
    REQUIRE(result["partialFingerprints"].size() == 1);

    // Invalid UTF-8 must not crash JSON; control bytes must not reach the terminal.
    std::string out;
    REQUIRE(scan(repo, {"--format", "json"}, &out) == 1);
    REQUIRE(nlohmann::json::parse(out)["findings"][0]["blocking"] == true);
    REQUIRE(scan(repo, {}, &out) == 1);
    REQUIRE(out.find('\x1b') == std::string::npos);

    REQUIRE(scan(repo, {"--output", "/nonexistent/x"}) == 2);
}

TEST_CASE("Text report groups findings and sorts them by severity", "[policy][cli]") {
    const GitRepo repo("text");
    const std::string key = fake_aws_key('T');
    repo.write("a.py", "password = \"q8Zk2LmX0pVw\"\n");
    repo.write("b.py", "k = \"" + key + "\"\n");
    repo.write("tests/c.py", "password = \"q8Zk2LmX0pVw\"\n");
    std::string out;
    REQUIRE(scan(repo, {}, &out) == 1);
    REQUIRE(out ==
            "SECRETS (2)\n\n"
            "  SEVERITY  CONFIDENCE  RULE               SECRET    LOCATION\n"
            "  critical  1.00        aws-access-key-id  AKIA****  b.py:1:6\n"
            "  medium    0.70        generic-password   q8Zk****  a.py:1:13\n\n"
            "NOT BLOCKING (1)\n\n"
            "  SEVERITY  CONFIDENCE  RULE              SECRET    LOCATION\n"
            "  medium    0.40        generic-password  q8Zk****  tests/c.py:1:13\n\n"
            "Found 2 secrets: 1 critical, 1 medium (3 files scanned).\n"
            "1 weaker match does not block: low confidence or severity.\n");
    REQUIRE(scan(repo, {"--verbose"}, &out) == 1);
    REQUIRE(out.find("ENTROPY  FINGERPRINT") != std::string::npos);
    // A long value does not push the other rows apart.
    repo.write("b.py", "k = \"postgres://u:" + std::string(20, 'x') + "Zq7" + std::string(60, 'w') +
                           "@db.corp.net/x\"\n");
    scan(repo, {"--no-redact"}, &out);
    REQUIRE(out.find("q8Zk2LmX0pVw" + std::string(60, ' ')) == std::string::npos);
}

TEST_CASE("Stale baseline entries are reported on full scans only", "[baseline][cli]") {
    const GitRepo repo("stale");
    repo.write("src/a.py", "k = \"" + fake_aws_key('J') + "\"\n");
    const auto base = (repo.base / "b.json").string();
    REQUIRE(scan(repo, {"--baseline-write", base}) == 0);
    std::string err;
    REQUIRE(scan(repo, {"--baseline", base}, nullptr, &err) == 0);
    REQUIRE(err.find("no longer found") == std::string::npos);
    repo.write("src/a.py", "clean\n");
    REQUIRE(scan(repo, {"--baseline", base}, nullptr, &err) == 0);
    REQUIRE(err.find("src/a.py (aws-access-key-id)") != std::string::npos);
    REQUIRE(scan(repo, {"--baseline", base, "--exclude", "x"}, nullptr, &err) == 0);
    REQUIRE(err.find("no longer found") == std::string::npos);
}

TEST_CASE("rules lint", "[rules][cli]") {
    const GitRepo repo("lint");
    REQUIRE(repo.run({SENTINEL_BINARY_PATH, "rules", "lint"}).exit_code == 0);
    repo.write("bad.toml",
               "[[rules]]\nid = 'Bad_ID'\nregex = 'x*'\nkeywords = ['ABC']\ntypo = 1\n"
               "[[rules]]\nid = 'broken'\nregex = '('\n");
    const auto res = repo.run({SENTINEL_BINARY_PATH, "rules", "lint", "bad.toml"});
    REQUIRE(res.exit_code == 2);
    for (const char* expected : {"id must be", "must be lowercase", "blank", "typo", "broken"}) {
        INFO(expected);
        REQUIRE(res.stderr_data.find(expected) != std::string::npos);
    }
}

TEST_CASE("Scanning a directory Git ignores is not silently clean", "[discovery][cli]") {
    const GitRepo repo("ignored");
    repo.write(".gitignore", "out/\n");
    repo.write("out/a.py", "k = \"" + fake_aws_key('K') + "\"\n");
    const auto res = repo.run({SENTINEL_BINARY_PATH, "scan", "out"});
    REQUIRE(res.exit_code == 0);
    REQUIRE(res.stderr_data.find("nothing to scan") != std::string::npos);
}
