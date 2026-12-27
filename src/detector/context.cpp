#include "sentinel/detector/context.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <initializer_list>
#include <string>

namespace sentinel {
namespace {

constexpr int kReferenceOrPlaceholder = 10;
constexpr int kUnnamedDigest = 30;
constexpr int kLowRiskPathPenalty = 30;
constexpr int kCommentPenalty = 10;
constexpr int kNamedQuotedBonus = 10;

std::string lower(std::string_view s) {
    std::string out(s);
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

bool is_alnum(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0;
}

bool is_name_char(char c) {
    return is_alnum(c) || c == '_' || c == '-' || c == '.' || c == '$';
}

bool contains_any(std::string_view text, std::initializer_list<std::string_view> words) {
    return std::any_of(words.begin(), words.end(),
                       [&](std::string_view w) { return text.find(w) != std::string_view::npos; });
}

std::string_view trim_right(std::string_view s) {
    const auto end = s.find_last_not_of(" \t");
    return end == std::string_view::npos ? std::string_view{} : s.substr(0, end + 1);
}

// Longest run of one repeated character.
std::size_t longest_run(std::string_view s) {
    std::size_t best = 0;
    std::size_t run = 0;
    for (std::size_t i = 0; i < s.size(); ++i) {
        run = (i > 0 && s[i] == s[i - 1]) ? run + 1 : 1;
        best = std::max(best, run);
    }
    return best;
}

bool wrapped(std::string_view s, std::string_view open, std::string_view close) {
    return s.size() >= open.size() + close.size() && s.starts_with(open) && s.ends_with(close);
}

bool is_hex_digest_or_uuid(std::string_view s) {
    std::size_t hex = 0;
    std::size_t dashes = 0;
    for (const char c : s) {
        if (std::isxdigit(static_cast<unsigned char>(c)) != 0) {
            ++hex;
        } else if (c == '-') {
            ++dashes;
        } else {
            return false;
        }
    }
    if (dashes == 4 && hex == 32) return true;
    static constexpr std::array<std::size_t, 6> kSizes = {32, 40, 56, 64, 96, 128};
    return dashes == 0 && std::find(kSizes.begin(), kSizes.end(), hex) != kSizes.end();
}

}  // namespace

bool is_low_risk_path(std::string_view path) {
    const std::string p = lower(path);
    std::string_view rest = p;
    while (!rest.empty()) {
        const auto slash = rest.find('/');
        const auto part = rest.substr(0, slash);
        if (slash == std::string_view::npos) {
            // File name: test_x.py, x_test.go, x.spec.ts, x.test.js, README.md
            return part.starts_with("test_") ||
                   contains_any(part, {"_test.", ".test.", ".spec."}) ||
                   part.starts_with("readme") || part.ends_with(".md") || part.ends_with(".rst") ||
                   part.ends_with(".adoc");
        }
        for (const std::string_view dir :
             {"test",      "tests",  "testing",   "testdata", "test-data", "test_data",
              "__tests__", "spec",   "specs",     "fixture",  "fixtures",  "__fixtures__",
              "mock",      "mocks",  "__mocks__", "doc",      "docs",      "example",
              "examples",  "sample", "samples"}) {
            if (part == dir) return true;
        }
        rest.remove_prefix(slash + 1);
    }
    return false;
}

bool is_placeholder(std::string_view value) {
    if (value.empty()) return true;
    if (wrapped(value, "<", ">") || wrapped(value, "[", "]") || wrapped(value, "%", "%") ||
        wrapped(value, "{", "}") || wrapped(value, "__", "__")) {
        return true;
    }
    const std::string v = lower(value);
    if (contains_any(
            v, {"example",    "changeme",   "change_me", "change-me", "placeholder", "your_",
                "your-",      "yourkey",    "yourtoken", "yourpass",  "yoursecret",  "replaceme",
                "replace_me", "replace-me", "insert_",   "insert-",   "redacted",    "dummy",
                "not-a-real", "notreal",    "fake",      "xxxx",      "****",        "....",
                "1234567890", "0123456789", "abcdefgh"})) {
        return true;
    }
    // The bare word for a credential, or a literal that means "nothing here".
    for (const std::string_view word :
         {"password",  "passwd", "pass",     "secret", "token", "apikey",   "api_key", "api-key",
          "key",       "user",   "username", "none",   "null",  "nil",      "true",    "false",
          "undefined", "string", "test",     "todo",   "tbd",   "required", "optional"}) {
        if (v == word) return true;
    }
    if (longest_run(v) >= 8) return true;
    std::string distinct = v;
    std::sort(distinct.begin(), distinct.end());
    distinct.erase(std::unique(distinct.begin(), distinct.end()), distinct.end());
    return value.size() >= 6 && distinct.size() <= 2;
}

bool is_reference(std::string_view value, std::string_view after, bool quoted) {
    // Template and shell substitutions work inside quotes too.
    if (contains_any(value, {"${", "$(", "{{", "%(", "#{"})) return true;
    if (value.starts_with('$') && value.size() > 1 &&
        std::all_of(value.begin() + 1, value.end(),
                    [](char c) { return is_alnum(c) || c == '_'; })) {
        return true;
    }
    if (quoted) return false;
    if (!after.empty() && (after.front() == '(' || after.front() == '[')) return true;
    const std::string v = lower(value);
    if (contains_any(v, {"getenv", "environ", "process.env", "env.", "secrets.", "vault:"})) {
        return true;
    }
    // Dotted identifiers without digits are code: config.password, self.token, args.secret
    return v.find('.') != std::string::npos && std::all_of(v.begin(), v.end(), [](char c) {
               return std::isalpha(static_cast<unsigned char>(c)) != 0 || c == '_' || c == '.';
           });
}

std::string_view assigned_name(std::string_view before) {
    // Drop the opening quote (and a string prefix such as b or f), then the operator.
    before = trim_right(before);
    if (!before.empty() &&
        (before.back() == '"' || before.back() == '\'' || before.back() == '`')) {
        before.remove_suffix(1);
        if (before.size() >= 2 && !is_name_char(before[before.size() - 2]) &&
            contains_any(before.substr(before.size() - 1), {"b", "f", "r", "u", "L", "@"})) {
            before.remove_suffix(1);
        }
    }
    before = trim_right(before);
    const auto op_end = before.find_last_not_of("=:>~+(");
    const bool has_operator = op_end == std::string_view::npos || op_end + 1 < before.size();
    before = trim_right(before.substr(0, op_end + 1));
    if (!has_operator) {
        // "--password hunter2"
        const auto start = before.find_last_of(" \t");
        const auto word = before.substr(start + 1);
        return word.starts_with("--") ? word.substr(2) : std::string_view{};
    }
    // `"name": `, `name[...]`, or a type annotation `name: str = `
    while (!before.empty() &&
           (before.back() == '"' || before.back() == '\'' || before.back() == ']')) {
        before.remove_suffix(1);
    }
    std::size_t start = before.size();
    while (start > 0 && is_name_char(before[start - 1])) --start;
    const auto name = before.substr(start);
    const std::string type = lower(name);
    if (type == "str" || type == "string" || type == "any") {
        const auto head = trim_right(before.substr(0, start));
        if (head.ends_with(':')) return assigned_name(head);
    }
    return name;
}

bool is_secret_name(std::string_view name) {
    std::string n;
    for (const char c : name) {
        if (is_alnum(c)) n += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    if (contains_any(n, {"publickey", "keyid", "tokentype", "passwordfield", "keyname",
                         "secretname", "tokenurl"})) {
        return false;
    }
    return contains_any(n, {"password", "passwd", "passphrase", "secret", "token", "apikey",
                            "accesskey", "privatekey", "authkey", "encryptionkey", "signingkey",
                            "credential", "masterkey", "licensekey", "sessionkey"}) ||
           n == "pwd" || n == "pass" || n.ends_with("pwd") || n.ends_with("dbpass") ||
           n == "auth" || n == "key";
}

bool is_digest_name(std::string_view name) {
    return contains_any(lower(name), {"commit", "sha", "hash", "checksum", "digest", "md5", "etag",
                                      "integrity", "revision", "fingerprint", "uuid", "guid"});
}

bool is_comment_line(std::string_view line) {
    const auto start = line.find_first_not_of(" \t");
    if (start == std::string_view::npos) return false;
    line.remove_prefix(start);
    return line.starts_with("//") || line.starts_with("/*") || line.starts_with("* ") ||
           line.starts_with("<!--") || line.starts_with("-- ") || line.starts_with(";") ||
           (line.starts_with("#") && !line.starts_with("#!") && !line.starts_with("#define"));
}

int assess_confidence(std::string_view line, std::size_t start, std::size_t end, MatchKind kind,
                      int base, bool low_risk_path) {
    const auto value = line.substr(start, end - start);
    const auto before = line.substr(0, start);
    const auto after = line.substr(end);
    const bool quoted = !before.empty() && !after.empty() && before.back() == after.front() &&
                        (after.front() == '"' || after.front() == '\'' || after.front() == '`');

    if (is_placeholder(value)) return kReferenceOrPlaceholder;
    // A provider format is a literal credential even when passed to a call.
    if (kind != MatchKind::Provider && is_reference(value, after, quoted)) {
        return kReferenceOrPlaceholder;
    }

    int confidence = base;
    if (kind != MatchKind::Provider) {
        const auto name = assigned_name(before);
        const bool secret_name = is_secret_name(name);
        if (kind == MatchKind::Entropy && !secret_name &&
            (is_digest_name(name) || is_hex_digest_or_uuid(value))) {
            confidence = kUnnamedDigest;
        } else if (secret_name && quoted) {
            confidence += kNamedQuotedBonus;
        }
    }
    if (low_risk_path) confidence -= kLowRiskPathPenalty;
    if (is_comment_line(line)) confidence -= kCommentPenalty;
    return std::clamp(confidence, 0, 100);
}

}  // namespace sentinel
