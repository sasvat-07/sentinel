#include <sys/stat.h>
#include <unistd.h>

#include <catch2/catch_test_macros.hpp>
#include <filesystem>
#include <fstream>
#include <string>

#include "sentinel/core/ruleset.hpp"
#include "sentinel/detector/scanner.hpp"
#include "sentinel/detector/starter_rules.hpp"
#include "sentinel/scanner/file_scanner.hpp"
#include "sentinel/scanner/parallel_scan.hpp"

TEST_CASE("Edge cases in scan_buffer", "[edge]") {
    auto rs = sentinel::RuleSet::compile(sentinel::starter_rules(), sentinel::default_allowlist());
    REQUIRE(rs.has_value());
    sentinel::ScanOptions opt;
    opt.enable_entropy_pass = false;

    SECTION("empty file and only newlines") {
        REQUIRE(sentinel::scan_buffer("a.txt", "", rs.value(), opt).empty());
        REQUIRE(sentinel::scan_buffer("a.txt", "\n\n\r\n\n", rs.value(), opt).empty());
    }

    SECTION("5 MB single line with secret beyond first window and across window boundary") {
        const std::string key = std::string("AK") + "IA" + "9999888877776666";
        std::string huge(5ULL * 1024ULL * 1024ULL, 'z');
        // Place secret near the 64 KiB boundary so it sits in the overlap region.
        const std::size_t boundary_pos = opt.max_line - 6;
        huge.replace(boundary_pos, key.size(), key);
        // Place another secret deep inside the line.
        const std::size_t deep_pos = 3ULL * 1024ULL * 1024ULL;
        huge.replace(deep_pos, key.size(), key);

        // Surround with spaces so \b matches cleanly.
        huge[boundary_pos - 1] = ' ';
        huge[boundary_pos + key.size()] = ' ';
        huge[deep_pos - 1] = ' ';
        huge[deep_pos + key.size()] = ' ';

        const auto findings = sentinel::scan_buffer("huge.txt", huge, rs.value(), opt);
        REQUIRE(findings.size() == 2);
        REQUIRE(findings[0].rule_id == "aws-access-key-id");
        REQUIRE(findings[0].line == 1);
        REQUIRE(findings[1].rule_id == "aws-access-key-id");
        REQUIRE(findings[1].line == 1);
    }

    SECTION("invalid UTF-8 bytes alongside a valid secret") {
        const std::string key = std::string("AK") + "IA" + "ABCDEF0123456789";
        const std::string raw = std::string("\xff\xfe\x80 ") + key + " \xc3\x28\n";
        const auto findings = sentinel::scan_buffer("bad_utf8.txt", raw, rs.value(), opt);
        REQUIRE(findings.size() == 1);
        REQUIRE(findings[0].secret == key);
    }
}

TEST_CASE("Permission denied file yields error result", "[edge]") {
    if (::geteuid() == 0) {
        SUCCEED("Skipped permission-denied test when running as root");
        return;
    }
    const auto p = std::filesystem::temp_directory_path() /
                   ("sentinel_noperm_" + std::to_string(::getpid()) + ".txt");
    {
        std::ofstream out(p);
        out << "secret\n";
    }
    ::chmod(p.c_str(), 0000);

    std::string buf;
    auto res = sentinel::read_file_into(p, 1024, buf);
    ::chmod(p.c_str(), 0644);
    std::filesystem::remove(p);

    REQUIRE_FALSE(res.has_value());
}

TEST_CASE("Aborted regex matching is reported, not treated as clean", "[edge]") {
    const auto p = std::filesystem::temp_directory_path() /
                   ("sentinel_redos_" + std::to_string(::getpid()) + ".txt");
    {
        std::ofstream out(p);
        out << std::string(40, 'a') << "!\n";
    }
    sentinel::Rule evil;
    evil.id = "evil-rule";
    evil.regex = "(a+)+$";
    auto rs = sentinel::RuleSet::compile({evil});
    REQUIRE(rs.has_value());

    std::vector<sentinel::FileTask> tasks{{p, "redos.txt", 42}};
    const sentinel::StopFlag stop;
    const auto res = sentinel::scan_files(tasks, rs.value(), sentinel::ScanOptions{}, stop);
    std::filesystem::remove(p);

    REQUIRE(res.findings.empty());
    REQUIRE(res.errors.size() == 1);
    REQUIRE(res.errors[0].file == "redos.txt");
    REQUIRE(res.errors[0].message.find("evil-rule") != std::string::npos);
}
