#include "sentinel/detector/starter_rules.hpp"

namespace sentinel {

std::vector<Rule> starter_rules() {
    return {
        Rule{
            .id = "aws-access-key-id",
            .description = "AWS access key ID",
            .regex = R"(\b((?:AKIA|ASIA)[A-Z0-9]{16})\b)",
            .secret_group = 1,
            .keywords = {"akia", "asia"},
            .stopwords = {},
            .tags = {"cloud", "aws"},
            .entropy_min = std::nullopt,
            .severity = Severity::Critical,
        },
        Rule{
            .id = "github-token",
            .description = "GitHub personal access or OAuth token",
            .regex = R"(\b((?:gh[pousr]_[A-Za-z0-9]{36})|(?:github_pat_[A-Za-z0-9_]{22,255}))\b)",
            .secret_group = 1,
            .keywords = {"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"},
            .stopwords = {},
            .tags = {"vcs", "github"},
            .entropy_min = std::nullopt,
            .severity = Severity::Critical,
        },
        Rule{
            .id = "pem-private-key",
            .description = "PEM-encoded private key header",
            .regex =
                R"(-----BEGIN (?:(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----)",
            .secret_group = 0,
            .keywords = {"private key"},
            .stopwords = {},
            .tags = {"crypto", "key"},
            .entropy_min = std::nullopt,
            .severity = Severity::Critical,
        },
    };
}

Allowlist default_allowlist() {
    return Allowlist{
        .path_patterns = {},
        .regex_patterns = {},
        .stopwords = {"changeme", "your-key", "your_api_key", "replace-me"},
        .compiled_paths = {},
        .compiled_regexes = {},
    };
}

}  // namespace sentinel
