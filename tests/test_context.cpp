#include <catch2/catch_test_macros.hpp>
#include <random>
#include <string>
#include <vector>

#include "sentinel/core/config.hpp"
#include "sentinel/core/ruleset.hpp"
#include "sentinel/detector/context.hpp"
#include "sentinel/detector/keyword_matcher.hpp"
#include "sentinel/detector/scanner.hpp"

using namespace sentinel;

TEST_CASE("Keyword matcher agrees with a naive search", "[keywords]") {
    const std::vector<std::vector<std::string>> groups = {{"abc", "bc"}, {"c"},   {},
                                                          {"aab", ""},   {"b_1"}, {"abcab"}};
    const KeywordMatcher matcher(groups);
    std::mt19937 rng(1);
    for (int i = 0; i < 5000; ++i) {
        std::string text;
        for (std::size_t n = rng() % 14; n > 0; --n) text += "aAbBcC_1x\xff"[rng() % 10];
        std::string low = text;
        for (char& c : low) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        std::vector<std::uint8_t> expected(groups.size(), 0);
        for (std::size_t g = 0; g < groups.size(); ++g) {
            for (const auto& k : groups[g]) {
                if (!k.empty() && low.find(k) != std::string::npos) expected[g] = 1;
            }
        }
        std::vector<std::uint8_t> hits(groups.size(), 0);
        const bool any = matcher.match(text, hits);
        INFO(text);
        REQUIRE(hits == expected);
        REQUIRE(any == (expected != std::vector<std::uint8_t>(groups.size(), 0)));
    }
    std::vector<std::uint8_t> none;
    REQUIRE_FALSE(KeywordMatcher().match("abc", none));
}

TEST_CASE("Assigned names", "[context]") {
    REQUIRE(assigned_name("api_key = \"") == "api_key");
    REQUIRE(assigned_name("  \"apiKey\": \"") == "apiKey");
    REQUIRE(assigned_name("export DB_PASS=") == "DB_PASS");
    REQUIRE(assigned_name("password: str = '") == "password");
    REQUIRE(assigned_name("cfg['token'] = b'") == "token");
    REQUIRE(assigned_name("run --password ") == "password");
    REQUIRE(assigned_name("define('DB_PASSWORD', '") == "DB_PASSWORD");
    REQUIRE(assigned_name("hello ").empty());
    REQUIRE(assigned_name("").empty());
}

TEST_CASE("Placeholders, references, paths and comments", "[context]") {
    for (const char* v : {"changeme", "<your-key>", "xxxxxxxxxxxx", "AKIAIOSFODNN7EXAMPLE",
                          "aaaaaaaaaaaaaaaaaaaa", "password", "abababababab", ""}) {
        INFO(v);
        REQUIRE(is_placeholder(v));
    }
    REQUIRE_FALSE(is_placeholder("Tr0ub4dor&3"));
    REQUIRE_FALSE(is_placeholder("q8Zk2LmX0pVw"));

    REQUIRE(is_reference("${DB_PASS}", "", true));
    REQUIRE(is_reference("$DB_PASS", "", false));
    REQUIRE(is_reference("os.getenv", "(\"X\")", false));
    REQUIRE(is_reference("config.password", "", false));
    REQUIRE_FALSE(is_reference("config.password", "\"", true));
    REQUIRE_FALSE(is_reference("q8Zk2LmX0pVw", "", false));
    REQUIRE_FALSE(is_reference("$2b$12$abc", "", false));

    REQUIRE(is_low_risk_path("tests/a.py"));
    REQUIRE(is_low_risk_path("src/__tests__/a.js"));
    REQUIRE(is_low_risk_path("pkg/x_test.go"));
    REQUIRE(is_low_risk_path("README.md"));
    REQUIRE_FALSE(is_low_risk_path("src/latest/contest.py"));

    REQUIRE(is_comment_line("  # old key"));
    REQUIRE(is_comment_line("// x"));
    REQUIRE_FALSE(is_comment_line("#!/bin/sh"));
    REQUIRE_FALSE(is_comment_line("x = 1  # note"));
}

TEST_CASE("Context moves confidence as documented", "[context]") {
    auto cfg = parse_config(embedded_default_config(), "built-in");
    auto rules = RuleSet::compile(std::move(cfg.value().rules));
    REQUIRE(rules.has_value());
    const auto confidence = [&](const std::string& path, const std::string& line) {
        const auto found = scan_buffer(path, line, rules.value(), ScanOptions{});
        INFO(line);
        REQUIRE(found.size() == 1);
        return found[0].confidence;
    };
    const std::string aws = std::string("AK") + "IA" + "Q3ZK7MWX2TVB5NRJ";
    REQUIRE(confidence("src/a.py", "k = \"" + aws + "\"") == 1.0);
    REQUIRE(confidence("tests/a.py", "k = \"" + aws + "\"") == 0.7);
    REQUIRE(confidence("src/a.py", "# k = \"" + aws + "\"") == 0.8);
    // A literal key as the default of an env lookup is still a leak.
    REQUIRE(confidence("src/a.py", "k = os.getenv(\"K\", \"" + aws + "\")") == 1.0);

    REQUIRE(confidence("src/a.py", "password = \"q8Zk2LmX0pVw\"") == 0.7);
    REQUIRE(confidence("tests/a.py", "password = \"q8Zk2LmX0pVw\"") == 0.4);
    REQUIRE(confidence("src/a.py", "password = \"changeme\"") == 0.1);
    const std::string hex = "9f86d081884c7d659a2feaa0c55ad015";
    REQUIRE(confidence("src/a.py", "x = \"" + hex + "\"") == 0.3);
    REQUIRE(confidence("src/a.py", "commit = \"" + hex + "\"") == 0.3);
    REQUIRE(confidence("src/a.py", "token = \"" + hex + "\"") == 0.7);

    // Unquoted values are expressions in source code but literals in config files.
    REQUIRE(confidence("src/a.py", "password = q8Zk2LmX0pVw") == 0.1);
    REQUIRE(confidence("app.env", "password = q8Zk2LmX0pVw") == 0.6);
    REQUIRE(confidence("src/a.py", "run('mysql --password=q8Zk2LmX0pVw app')") == 0.6);

    // Words are not tokens, but they can be passwords. List items are neither.
    REQUIRE(confidence("src/a.js", "credentials: 'same-origin'") == 0.3);
    REQUIRE(confidence("src/a.js", "password: 'swordfish'") == 0.7);
    REQUIRE(confidence("src/a.py", "x = ['a', 'become_pass', 'become_flags']") == 0.3);
    REQUIRE(confidence("src/a.php", "define('DB_PASSWORD', 'hunter22');") == 0.7);

    // Local development databases.
    REQUIRE(confidence("a.env", "U=postgres://app:q8Zk2LmX@db.corp/app") == 0.75);
    REQUIRE(confidence("a.env", "U=postgres://app:q8Zk2LmX@localhost/app") == 0.3);
    REQUIRE(confidence("a.env", "U=postgres://admin:admin@db.corp/app") == 0.3);

    // Names about a secret, and public keys, are not secrets.
    REQUIRE(confidence("src/a.py", "tokenizer = \"queue-base-uncased\"") == 0.3);
    REQUIRE(confidence("A.java", "p.put(\"tokenizer\", \"queue-base-uncased\");") == 0.3);
    REQUIRE(confidence("src/a.py", "aws_access_key_id = \"yLryKGwcGc3ez9G8YAnj\"") == 0.7);
    REQUIRE(confidence("src/a.py",
                       "k = \"AAAAB3NzaC1yc2EAAAADAQABDlsUUSNvIr/LtCpIUhPWcdsPnTjPvvB68zdV\"") ==
            0.3);
}

TEST_CASE("Entropy pass ignores text that is not random", "[context]") {
    auto rs = RuleSet::compile({});
    REQUIRE(rs.has_value());
    const auto count = [&](const std::string& line) {
        return scan_buffer("a.txt", line, rs.value(), ScanOptions{}).size();
    };
    const std::string key = "q8Zk2LmX0pVwR7tYb3NcJ5hGd1SfA9eU";
    REQUIRE(count("x = '" + key + "'") == 1);
    REQUIRE(count("x = '-DCMAKE_C_COMPILER=x86_64-w64-mingw32-gcc'") == 0);
    REQUIRE(count("x = '18446744073709551615'") == 0);
    REQUIRE(count("x = 'MIIEMjCCAxqgAwIBAgIBATANBgkqhkiG9w0BAQUFADB7MQswCQYDVQQGEwJH'") == 0);
    REQUIRE(count("x = '" + std::string(1100, ' ') + key + "'") == 0);
}

TEST_CASE("Specific rules win, allowlists and inline ignores apply", "[context]") {
    auto cfg = parse_config(R"(
[[rules]]
id = "wide"
regex = 'tok=(\w+)'
secret_group = 1
tags = ["generic"]
[[rules]]
id = "narrow"
regex = 'ZZ\w+'
allowlist = { paths = ['^legacy/'], regexes = ['^ZZok'] }
)",
                            "t");
    REQUIRE(cfg.has_value());
    auto rs = RuleSet::compile(std::move(cfg.value().rules));
    REQUIRE(rs.has_value());
    const auto ids = [&](const char* path, const char* text) {
        std::string out;
        for (const auto& f : scan_buffer(path, text, rs.value(), ScanOptions{})) out += f.rule_id;
        return out;
    };
    REQUIRE(ids("a", "tok=ZZ91") == "narrow");
    REQUIRE(ids("a", "tok=QQ91") == "wide");
    REQUIRE(ids("a", "tok=ZZok1").empty());
    REQUIRE(ids("legacy/a", "tok=ZZ91").empty());
    REQUIRE(ids("a", "tok=QQ91  # sentinel:ignore").empty());

    ScanScratch scratch = rs.value().make_scratch();
    scan_buffer("a", "tok=QQ91 // sentinel:ignore\ntok=RR92\n", rs.value(), ScanOptions{}, scratch);
    REQUIRE(scratch.inline_ignored == 1);
}
