#include "sentinel/detector/context.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <initializer_list>
#include <string>

namespace sentinel {
namespace {

constexpr int kReferenceOrPlaceholder = 10;
constexpr int kLikelyData = 30;  // digests, ids and URL paths
constexpr int kLowRiskPathPenalty = 30;
constexpr int kCommentPenalty = 20;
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

// 1.2.3, ^4.0.0, >=2.1: dependency lists name packages like "pbkdf2-password".
bool is_version(std::string_view s) {
    const auto start = s.find_first_not_of("^~<>=v");
    if (start == std::string_view::npos) return false;
    s.remove_prefix(start);
    return s.find('.') != std::string_view::npos &&
           s.find_first_not_of("0123456789.") == std::string_view::npos;
}

// Text inside a URL or file path, such as a package download link in a lock file.
bool is_inside_path(std::string_view before, std::string_view value) {
    const auto quote = before.find_last_of("\"'`");
    const auto literal = quote == std::string_view::npos ? before : before.substr(quote + 1);
    if (literal.find("://") != std::string_view::npos) return true;
    // Base64 averages one '/' per 64 characters; paths have many.
    return static_cast<std::size_t>(std::count(value.begin(), value.end(), '/')) >
           2 + value.size() / 24;
}

// Names about a secret rather than holding one: tokenizer, password_field, token_url.
bool is_descriptive_name(std::string_view name) {
    std::string n;
    for (const char c : name) {
        if (is_alnum(c)) n += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    if (contains_any(n, {"tokeniz", "publickey"})) return true;
    // An access key id identifies the account and is reported with its secret half.
    if (n.ends_with("accesskeyid")) return false;
    for (const std::string_view suffix :
         {"field",   "name",     "url",         "uri",     "path",    "file",   "type",
          "label",   "prompt",   "policy",      "length",  "limit",   "count",  "expiry",
          "ttl",     "endpoint", "placeholder", "keyid",   "tokenid", "format", "regex",
          "pattern", "header",   "hint",        "message", "error"}) {
        if (n.ends_with(suffix)) return true;
    }
    return false;
}

// Words joined by separators: same-origin, authenticity_token, NewCredentials.
bool is_words(std::string_view s) {
    return std::all_of(s.begin(), s.end(), [](char c) {
        return std::isalpha(static_cast<unsigned char>(c)) != 0 ||
               std::string_view("_-.:/#!* ").find(c) != std::string_view::npos;
    });
}

bool is_password_name(std::string_view name) {
    const std::string n = lower(name);
    return contains_any(n, {"pass", "pwd"});
}

// Text in a string literal, given what precedes it on the line.
bool inside_literal(std::string_view before) {
    for (const char q : {'"', '\'', '`'}) {
        if (std::count(before.begin(), before.end(), q) % 2 == 1) return true;
    }
    return false;
}

// `['become_user', 'become_pass', ...]` is a list; `put("password", "...")` names its value.
bool is_list_item(std::string_view before) {
    before = trim_right(before);
    if (!before.empty()) before.remove_suffix(1);  // opening quote
    before = trim_right(before);
    if (!before.ends_with(',')) return false;
    before = trim_right(before.substr(0, before.size() - 1));
    if (before.empty()) return true;
    const char quote = before.back();
    if (quote != '"' && quote != '\'') return true;
    const auto open = before.substr(0, before.size() - 1).find_last_of(quote);
    return open == std::string_view::npos || !trim_right(before.substr(0, open)).ends_with('(');
}

// Password in a URL that is only good for local development, or repeats the user name.
bool is_local_url(std::string_view before, std::string_view value, std::string_view after) {
    const auto scheme = before.rfind("://");
    if (scheme == std::string_view::npos || !before.ends_with(':') || !after.starts_with('@')) {
        return false;
    }
    const auto user = before.substr(scheme + 3, before.size() - scheme - 4);
    if (user == value) return true;
    after.remove_prefix(1);
    return after.starts_with("localhost") || after.starts_with("127.0.0.1") ||
           after.starts_with("[::1]");
}

// SSH public keys start with their length-prefixed algorithm name, for example "ssh-rsa".
bool is_ssh_public_key(std::string_view s) {
    return s.starts_with("AAAAB3NzaC1") || s.starts_with("AAAAC3NzaC1") ||
           s.starts_with("AAAAE2VjZHNh") || s.starts_with("AAAAG");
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

bool is_source_code_path(std::string_view path) {
    const auto dot = path.rfind('.');
    if (dot == std::string_view::npos) return false;
    const std::string ext = lower(path.substr(dot + 1));
    for (const std::string_view e :
         {"c",   "h",     "cc",  "cpp",  "cxx",   "hh",  "hpp", "cs",     "java",   "kt",
          "kts", "scala", "go",  "rs",   "swift", "m",   "mm",  "py",     "pyi",    "rb",
          "php", "pl",    "pm",  "lua",  "js",    "jsx", "mjs", "cjs",    "ts",     "tsx",
          "mts", "cts",   "vue", "dart", "ex",    "exs", "erl", "hs",     "ml",     "clj",
          "r",   "jl",    "ps1", "psm1", "tf",    "zig", "nim", "groovy", "gradle", "svelte"}) {
        if (ext == e) return true;
    }
    return false;
}

PathTraits path_traits(std::string_view path) {
    return {.low_risk = is_low_risk_path(path), .source_code = is_source_code_path(path)};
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
                "1234567890", "0123456789", "abcdefgh",  "23456789",  "mypass"})) {
        return true;
    }
    // The bare word for a credential, or a literal that means "nothing here".
    for (const std::string_view word :
         {"password",  "passwd", "pass",     "secret", "token", "apikey", "api_key",  "api-key",
          "key",       "user",   "username", "none",   "null",  "nil",    "true",     "false",
          "undefined", "string", "postgres", "test",   "todo",  "tbd",    "required", "optional"}) {
        if (v == word) return true;
    }
    if (is_version(value)) return true;
    // Encoded binary data can hold a run of zero bytes, so the run must dominate the value.
    const std::size_t run = longest_run(v);
    if (run >= 8 && run * 3 >= v.size()) return true;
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
    // `put("name", "value")` and `define('NAME', 'value')`
    if (before.ends_with(',')) {
        const auto head = trim_right(before.substr(0, before.size() - 1));
        if (head.ends_with('"') || head.ends_with('\'')) {
            const auto name = head.substr(0, head.size() - 1);
            std::size_t start = name.size();
            while (start > 0 && is_name_char(name[start - 1])) --start;
            return name.substr(start);
        }
    }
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
    if (is_descriptive_name(name)) return false;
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
                      int base, PathTraits path) {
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
    const bool is_url = before.ends_with(':') && after.starts_with('@');
    const auto word = before.substr(before.find_last_of(" \t") + 1);
    const bool is_argument = word.starts_with("--") && word.ends_with('=');
    if (kind == MatchKind::Generic && path.source_code && !quoted && !is_url && !is_argument &&
        !inside_literal(before)) {
        return kReferenceOrPlaceholder;
    }

    int confidence = base;
    if (kind != MatchKind::Provider) {
        const auto name = assigned_name(before);
        const bool secret_name = is_secret_name(name);
        const bool word_value =
            kind == MatchKind::Generic && secret_name && is_words(value) &&
            // A word can be a password, but not one that names a password, like "become_pass".
            (!is_password_name(name) ||
             (is_secret_name(value) && value.find_first_of("_-") != std::string_view::npos));
        if (is_descriptive_name(name) || is_ssh_public_key(value) || word_value ||
            is_local_url(before, value, after) ||
            (kind == MatchKind::Generic && quoted && before.find(',') != std::string_view::npos &&
             is_list_item(before))) {
            confidence = kLikelyData;
        } else if (kind == MatchKind::Entropy && !secret_name &&
                   (is_digest_name(name) || is_hex_digest_or_uuid(value) ||
                    is_inside_path(before, value))) {
            confidence = kLikelyData;
        } else if (secret_name && quoted) {
            confidence += kNamedQuotedBonus;
        }
    }
    if (path.low_risk) confidence -= kLowRiskPathPenalty;
    if (is_comment_line(line)) confidence -= kCommentPenalty;
    return std::clamp(confidence, 0, 100);
}

}  // namespace sentinel
