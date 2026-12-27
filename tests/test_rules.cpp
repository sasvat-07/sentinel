#include <algorithm>
#include <catch2/catch_test_macros.hpp>
#include <filesystem>
#include <map>
#include <random>
#include <string>
#include <toml++/toml.hpp>
#include <vector>

#include "sentinel/core/config.hpp"
#include "sentinel/core/rules_lint.hpp"
#include "sentinel/core/ruleset.hpp"
#include "sentinel/detector/scanner.hpp"

namespace fs = std::filesystem;

namespace {

// Expand {{class:N}} into N pseudo-random characters and {{}} into nothing. Fixtures therefore hold
// no text that looks like a real credential, which would trip other scanners and push protection.
std::string expand(const std::string& text) {
    static const std::string kLower = "abcdefghijklmnopqrstuvwxyz";
    static const std::string kUpper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    static const std::string kDigit = "0123456789";
    static const std::map<std::string, std::string> kClasses = {
        {"alnum", kLower + kUpper + kDigit},
        {"b64", kLower + kUpper + kDigit + "+/"},
        {"hex", "0123456789abcdef"},
        {"upper", kUpper + kDigit},
        {"lower", kLower + kDigit},
        {"digit", kDigit},
        {"bech", "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"},
    };
    std::mt19937 rng(20261227);
    std::string out;
    std::size_t pos = 0;
    while (true) {
        const auto open = text.find("{{", pos);
        const auto close = open == std::string::npos ? open : text.find("}}", open);
        if (close == std::string::npos) return out + text.substr(pos);
        out += text.substr(pos, open - pos);
        const std::string body = text.substr(open + 2, close - open - 2);
        if (!body.empty()) {
            const auto colon = body.find(':');
            const std::string& alphabet = kClasses.at(body.substr(0, colon));
            for (int n = std::stoi(body.substr(colon + 1)); n > 0; --n) {
                out += alphabet[rng() % alphabet.size()];
            }
        }
        pos = close + 2;
    }
}

}  // namespace

TEST_CASE("Built-in rules pass lint and their fixtures", "[rules]") {
    auto cfg = sentinel::parse_config(sentinel::embedded_default_config(), "built-in");
    REQUIRE(cfg.has_value());
    const auto rules = cfg.value().rules;
    REQUIRE(rules.size() >= 50);
    for (const auto& p : sentinel::lint_rules(rules)) FAIL_CHECK(p);

    auto compiled = sentinel::RuleSet::compile(rules, std::move(cfg.value().allowlist));
    REQUIRE(compiled.has_value());
    const sentinel::FailPolicy policy{.fail_on = sentinel::Severity::Low, .min_confidence = 0.5};
    sentinel::ScanOptions opt;
    opt.enable_entropy_pass = false;

    for (const auto& rule : rules) {
        const fs::path file = fs::path(SENTINEL_RULE_TESTS) / (rule.id + ".toml");
        INFO(file.string());
        REQUIRE(fs::exists(file));
        const auto fixtures = toml::parse_file(file.string());
        for (const bool positive : {true, false}) {
            const auto* lines = fixtures.get_as<toml::array>(positive ? "positive" : "negative");
            REQUIRE(lines != nullptr);
            REQUIRE(lines->size() >= 3);
            for (const auto& node : *lines) {
                const std::string line = expand(node.value<std::string>().value());
                const auto found =
                    sentinel::scan_buffer("src/app.conf", line, compiled.value(), opt);
                const bool hit = std::any_of(found.begin(), found.end(), [&](const auto& f) {
                    return f.rule_id == rule.id && policy.blocks(f);
                });
                INFO((positive ? "expected a match: " : "expected no match: ") << line);
                CHECK(hit == positive);
                // One secret, one finding.
                if (positive) CHECK(found.size() == 1);
            }
        }
    }

    // Fixtures for rules that no longer exist would silently rot.
    for (const auto& e : fs::directory_iterator(SENTINEL_RULE_TESTS)) {
        const auto id = e.path().stem().string();
        INFO(id);
        CHECK(std::any_of(rules.begin(), rules.end(), [&](const auto& r) { return r.id == id; }));
    }
}
