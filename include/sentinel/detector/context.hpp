#pragma once

#include <cstddef>
#include <string_view>

namespace sentinel {

// Context filtering: how likely is a match to be a real secret, judging by the text around it?
// Confidence is in percent (0-100). Everything here is a pure function.

// Test, fixture, example and documentation paths.
bool is_low_risk_path(std::string_view path);
// Languages where an unquoted value is an expression, unlike YAML, .env or shell.
bool is_source_code_path(std::string_view path);

// Facts about the file, computed once per file.
struct PathTraits {
    bool low_risk = false;
    bool source_code = false;
};
PathTraits path_traits(std::string_view path);

// Values that stand in for a secret: "changeme", "<your-key>", "xxxxxxxx", "${TOKEN}".
bool is_placeholder(std::string_view value);

// A reference to a secret held elsewhere: os.getenv(...), process.env.X, config.password.
// `value` is the matched text and `after` is what follows it on the line.
bool is_reference(std::string_view value, std::string_view after, bool quoted);

// The identifier a value is assigned to (`name = value`, `name: value`, `"name": "value"`,
// `--name value`), given the text before the value. Empty if there is none.
std::string_view assigned_name(std::string_view before);

// Names such as api_key, clientSecret or DB_PASSWORD.
bool is_secret_name(std::string_view name);
// Names such as commit, sha256, checksum, etag or integrity.
bool is_digest_name(std::string_view name);

bool is_comment_line(std::string_view line);

enum class MatchKind {
    Provider,  // a rule for one specific credential format
    Generic,   // a rule that relies on the variable name
    Entropy,   // random-looking text only
};

// Confidence for the match at [start, end) in `line`, starting from `base`.
int assess_confidence(std::string_view line, std::size_t start, std::size_t end, MatchKind kind,
                      int base, PathTraits path);

}  // namespace sentinel
