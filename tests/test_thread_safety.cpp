#include <catch2/catch_test_macros.hpp>
#include <string>
#include <thread>
#include <vector>

#include "sentinel/core/ruleset.hpp"
#include "sentinel/detector/scanner.hpp"
#include "sentinel/detector/starter_rules.hpp"

TEST_CASE("scan_buffer is thread-safe across 16 concurrent std::threads", "[thread_safety]") {
    auto rs_res =
        sentinel::RuleSet::compile(sentinel::starter_rules(), sentinel::default_allowlist());
    REQUIRE(rs_res.has_value());
    const sentinel::RuleSet rules = std::move(rs_res.value());
    const sentinel::ScanOptions opt;

    const std::string aws = std::string("AK") + "IA" + "0123456789ABCDEF";
    const std::string gh = std::string("gh") + "p_" + std::string(36, 'Z');
    const std::string pem = std::string("-----BEGIN EC ") + "PRI" + "VATE KEY-----";
    const std::string sample =
        "line1 clean\n"
        "aws = \"" +
        aws +
        "\"\n"
        "gh = \"" +
        gh +
        "\"\n"
        "hex = \"0123456789abcdef0123456789abcdef\"\n" +
        pem + "\n";

    auto baseline = sentinel::scan_buffer("sample.txt", sample, rules, opt);
    sentinel::sort_findings(baseline);
    REQUIRE(baseline.size() >= 3);

    constexpr int kThreads = 16;
    constexpr int kIterations = 25;
    std::vector<std::vector<sentinel::Finding>> results(kThreads);
    std::vector<std::thread> threads;
    threads.reserve(kThreads);

    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&, t]() {
            for (int iter = 0; iter < kIterations; ++iter) {
                auto f = sentinel::scan_buffer("sample.txt", sample, rules, opt);
                sentinel::sort_findings(f);
                if (iter == kIterations - 1) {
                    results[static_cast<std::size_t>(t)] = std::move(f);
                }
            }
        });
    }
    for (auto& th : threads) th.join();

    for (int t = 0; t < kThreads; ++t) {
        const auto& got = results[static_cast<std::size_t>(t)];
        REQUIRE(got.size() == baseline.size());
        for (std::size_t i = 0; i < baseline.size(); ++i) {
            REQUIRE(got[i].rule_id == baseline[i].rule_id);
            REQUIRE(got[i].line == baseline[i].line);
            REQUIRE(got[i].column == baseline[i].column);
            REQUIRE(got[i].fingerprint == baseline[i].fingerprint);
        }
    }
}
