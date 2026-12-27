#include <catch2/catch_test_macros.hpp>
#include <string>

#include "sentinel/core/ruleset.hpp"
#include "sentinel/detector/scanner.hpp"
#include "sentinel/detector/starter_rules.hpp"

namespace {

// Assemble synthetic test tokens so source files never contain literal scanner triggers.
std::string make_aws_key() {
    return std::string("AK") + "IA" + "0123456789ABCDEF";
}

std::string make_gh_token() {
    return std::string("gh") + "p_" + std::string(36, 'A');
}

std::string make_pem_header() {
    return std::string("-----BEGIN RSA ") + "PRI" + "VATE KEY-----";
}

}  // namespace

TEST_CASE("Starter rules detect positives and reject negatives", "[detection]") {
    auto rs = sentinel::RuleSet::compile(sentinel::starter_rules(), sentinel::default_allowlist());
    REQUIRE(rs.has_value());
    sentinel::ScanOptions opt;
    opt.enable_entropy_pass = false;

    SECTION("AWS access key ID") {
        const std::string key = make_aws_key();
        const auto pos = sentinel::scan_buffer("cfg.py", "k = \"" + key + "\"\n", rs.value(), opt);
        REQUIRE(pos.size() == 1);
        REQUIRE(pos[0].rule_id == "aws-access-key-id");
        REQUIRE(pos[0].secret == key);
        REQUIRE(pos[0].line == 1);
        REQUIRE(pos[0].column == 6);

        // Negative: too short
        const std::string short_key = std::string("AK") + "IA" + "12345";
        const auto neg = sentinel::scan_buffer("cfg.py", short_key + "\n", rs.value(), opt);
        REQUIRE(neg.empty());
    }

    SECTION("GitHub token") {
        const std::string tok = make_gh_token();
        const auto pos = sentinel::scan_buffer("env", "TOKEN=" + tok + "\n", rs.value(), opt);
        REQUIRE(pos.size() == 1);
        REQUIRE(pos[0].rule_id == "github-token");
        REQUIRE(pos[0].secret == tok);

        const std::string short_tok = std::string("gh") + "p_short";
        const auto neg = sentinel::scan_buffer("env", short_tok + "\n", rs.value(), opt);
        REQUIRE(neg.empty());
    }

    SECTION("PEM private key header") {
        const std::string hdr = make_pem_header();
        const auto pos = sentinel::scan_buffer("id_rsa", hdr + "\nbody\n", rs.value(), opt);
        REQUIRE(pos.size() == 1);
        REQUIRE(pos[0].rule_id == "pem-private-key");
        REQUIRE(pos[0].line == 1);

        const std::string pgp = std::string("-----BEGIN PGP ") + "PRI" + "VATE KEY BLOCK-----";
        REQUIRE(sentinel::scan_buffer("key.asc", pgp + "\n", rs.value(), opt).size() == 1);

        const auto neg =
            sentinel::scan_buffer("pub.pem", "-----BEGIN PUBLIC KEY-----\n", rs.value(), opt);
        REQUIRE(neg.empty());
    }
}

TEST_CASE("Allowlists and stopwords suppress matches", "[detection]") {
    sentinel::Allowlist allow;
    allow.path_patterns = {R"((^|/)vendor/)"};
    allow.stopwords = {"dummyvalue"};
    allow.regex_patterns = {R"(^SKIP_.*)"};

    sentinel::Rule r;
    r.id = "custom-tok";
    r.regex = R"(TOK=([A-Za-z0-9_]+))";
    r.secret_group = 1;
    auto rs = sentinel::RuleSet::compile({r}, std::move(allow));
    REQUIRE(rs.has_value());

    sentinel::ScanOptions opt;
    opt.enable_entropy_pass = false;

    REQUIRE(sentinel::scan_buffer("vendor/a.txt", "TOK=REALVALUE123\n", rs.value(), opt).empty());
    REQUIRE(sentinel::scan_buffer("src/a.txt", "TOK=my_dummyvalue_1\n", rs.value(), opt).empty());
    REQUIRE(sentinel::scan_buffer("src/a.txt", "TOK=SKIP_THIS_ONE\n", rs.value(), opt).empty());
    REQUIRE(sentinel::scan_buffer("src/a.txt", "TOK=REALVALUE123\n", rs.value(), opt).size() == 1);
}

TEST_CASE("Entropy pass flags high-entropy hex and base64 literals", "[detection]") {
    auto rs = sentinel::RuleSet::compile({}, {});
    REQUIRE(rs.has_value());
    sentinel::ScanOptions opt;

    // 32-char high-entropy hex string (all 16 hex digits)
    const std::string hex_line = R"(key = "0123456789abcdef0123456789abcdef")";
    const auto hex_findings = sentinel::scan_buffer("a.py", hex_line, rs.value(), opt);
    REQUIRE(hex_findings.size() == 1);
    REQUIRE(hex_findings[0].rule_id == "generic-high-entropy-hex");

    // A labeled digest is not a secret
    const std::string digest = R"(img = "sha256:0123456789abcdef0123456789abcdef")";
    REQUIRE(sentinel::scan_buffer("a.py", digest, rs.value(), opt).empty());

    // Low-entropy repeated literal should NOT be flagged
    const std::string low_line = R"(key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")";
    REQUIRE(sentinel::scan_buffer("a.py", low_line, rs.value(), opt).empty());
}

TEST_CASE("RuleSet rejects invalid regex and invalid secret_group", "[detection]") {
    sentinel::Rule bad_regex;
    bad_regex.id = "broken-rule";
    bad_regex.regex = "(unclosed";
    auto res1 = sentinel::RuleSet::compile({bad_regex});
    REQUIRE_FALSE(res1.has_value());
    REQUIRE(res1.error().message.find("broken-rule") != std::string::npos);

    sentinel::Rule bad_group;
    bad_group.id = "bad-group-rule";
    bad_group.regex = "(abc)";
    bad_group.secret_group = 3;
    auto res2 = sentinel::RuleSet::compile({bad_group});
    REQUIRE_FALSE(res2.has_value());
    REQUIRE(res2.error().message.find("bad-group-rule") != std::string::npos);
}
