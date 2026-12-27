#include "sentinel/detector/scanner.hpp"

#include <pcre2.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstddef>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#include "sentinel/core/sha256.hpp"
#include "sentinel/detector/context.hpp"
#include "sentinel/detector/entropy.hpp"
#include "sentinel/detector/line_splitter.hpp"

namespace sentinel {
namespace {

void to_lower_into(std::string_view src, std::string& dst) {
    dst.resize(src.size());
    for (std::size_t i = 0; i < src.size(); ++i) {
        dst[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(src[i])));
    }
}

bool is_rule_stopword(std::string_view secret, const std::vector<std::string>& stopwords) {
    if (stopwords.empty()) return false;
    std::string lower;
    to_lower_into(secret, lower);
    for (const auto& sw : stopwords) {
        if (!sw.empty() && lower.find(sw) != std::string_view::npos) return true;
    }
    return false;
}

constexpr double kEntropyBase = 0.6;
constexpr std::string_view kIgnoreMarker = "sentinel:ignore";

// Confidence as a fraction. Works in whole percents so thresholds compare exactly.
double confidence_of(std::string_view line, std::size_t start, std::size_t len, MatchKind kind,
                     double base, PathTraits traits) {
    const int percent = static_cast<int>(std::lround(base * 100.0));
    return assess_confidence(line, start, start + len, kind, percent, traits) / 100.0;
}

bool overlaps_any(const std::vector<std::pair<std::size_t, std::size_t>>& spans, std::size_t start,
                  std::size_t end) {
    return std::any_of(spans.begin(), spans.end(),
                       [&](const auto& s) { return start < s.second && end > s.first; });
}

// Character classes, looked up per byte in the hottest loops.
constexpr std::uint8_t kQuote = 1;
constexpr std::uint8_t kBase64 = 2;  // standard and URL-safe alphabets
constexpr std::uint8_t kHex = 4;

constexpr std::array<std::uint8_t, 256> kCharClass = [] {
    std::array<std::uint8_t, 256> t{};
    const auto add = [&](std::string_view chars, std::uint8_t cls) {
        for (const char c : chars) t[static_cast<unsigned char>(c)] |= cls;
    };
    add("\"'", kQuote);
    add("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-", kBase64);
    add("0123456789abcdefABCDEF", kHex);
    return t;
}();

bool has_class(char c, std::uint8_t cls) {
    return (kCharClass[static_cast<unsigned char>(c)] & cls) != 0;
}

bool is_pure_hex(std::string_view s) {
    return std::all_of(s.begin(), s.end(), [](char c) { return has_class(c, kHex); });
}

// True if the token at `pos` is labeled as something other than a secret: a digest such as
// "sha256:<hex>" (container references, Sentinel's own baselines), a subresource-integrity value
// such as "sha512-<base64>", or the payload of a data URI.
bool is_labeled_data(std::string_view text, std::size_t pos) {
    const std::string_view before = text.substr(0, pos);
    for (const std::string_view label : {"sha1:", "sha256:", "sha384:", "sha512:", ";base64,"}) {
        if (before.ends_with(label)) return true;
    }
    const std::string_view token = text.substr(pos);
    for (const std::string_view label : {"sha1-", "sha256-", "sha384-", "sha512-"}) {
        if (token.starts_with(label)) return true;
    }
    return false;
}

constexpr std::size_t kMaxEntropyLiteral = 1024;

// Entropy alone also flags paths, compiler flags, identifiers and big numbers. Random keys mix
// letters with digits and have at least one long stretch without separators.
bool looks_random(std::string_view token) {
    bool digit = false;
    bool letter = false;
    std::size_t run = 0;
    std::size_t longest = 0;
    for (const char c : token) {
        const bool is_digit = c >= '0' && c <= '9';
        const bool is_letter = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
        digit |= is_digit;
        letter |= is_letter;
        run = is_digit || is_letter ? run + 1 : 0;
        longest = std::max(longest, run);
    }
    if (!digit || !letter || longest < 12) return false;
    // DER certificates start "MII?..CC"; private keys do not.
    return !(token.starts_with("MII") && token.size() >= 8 && token.substr(6, 2) == "CC");
}

// Entropy pass: tokenize base64-like and hex-like runs (>= entropy_min_len chars) inside
// quoted literals and flag high-entropy runs not already emitted by a regex rule on that span.
void run_entropy_pass(std::string_view path, std::string_view window, std::size_t base_offset,
                      std::uint32_t line_no, const RuleSet& rules, const ScanOptions& opt,
                      ScanScratch& scratch, bool is_windowed, PathTraits traits,
                      std::unordered_set<std::uint64_t>& seen_keys,
                      const std::vector<std::pair<std::size_t, std::size_t>>& covered_spans,
                      std::vector<Finding>& out) {
    std::size_t i = 0;
    while (i < window.size()) {
        const char q = window[i];
        if (!has_class(q, kQuote)) {
            ++i;
            continue;
        }
        const std::size_t lit_start = i + 1;
        std::size_t lit_end = lit_start;
        while (lit_end < window.size()) {
            if (window[lit_end] == '\\' && lit_end + 1 < window.size()) {
                lit_end += 2;
                continue;
            }
            if (window[lit_end] == q) break;
            ++lit_end;
        }
        if (lit_end >= window.size()) {
            // Unclosed quote; skip opening quote and continue.
            i = lit_start;
            continue;
        }

        const std::string_view literal = window.substr(lit_start, lit_end - lit_start);
        // Keys sit in short literals. Long ones are embedded documents such as SVG or JSON.
        if (literal.size() < opt.entropy_min_len || literal.size() > kMaxEntropyLiteral) {
            i = lit_end + 1;
            continue;
        }
        // Tokenize contiguous base64-like / hex-like runs inside the quoted literal.
        std::size_t pos = 0;
        while (pos < literal.size()) {
            while (pos < literal.size() && !has_class(literal[pos], kBase64)) {
                ++pos;
            }
            const std::size_t tok_start = pos;
            while (pos < literal.size() && has_class(literal[pos], kBase64)) {
                ++pos;
            }
            const std::size_t tok_len = pos - tok_start;
            if (tok_len < opt.entropy_min_len) continue;

            const std::string_view token = literal.substr(tok_start, tok_len);
            const std::size_t abs_start = base_offset + lit_start + tok_start;
            const std::size_t abs_end = abs_start + tok_len;

            // Skip spans already matched by a specific regex rule on this line.
            if (overlaps_any(covered_spans, abs_start, abs_end)) continue;

            const bool hex = is_pure_hex(token);
            if (is_labeled_data(literal, tok_start) || !looks_random(token)) continue;

            const double ent = shannon_entropy(token);
            const double threshold = hex ? opt.entropy_hex_threshold : opt.entropy_base64_threshold;
            if (ent < threshold) continue;

            if (rules.is_secret_allowlisted(token, scratch)) continue;

            if (is_windowed) {
                const std::uint64_t key =
                    (static_cast<std::uint64_t>(abs_start) << 16U) ^ 0x9e3779b97f4a7c15ULL;
                if (!seen_keys.insert(key).second) continue;
            }

            Finding f;
            f.rule_id = hex ? "generic-high-entropy-hex" : "generic-high-entropy-base64";
            f.file = std::string(path);
            f.line = line_no;
            f.column = static_cast<std::uint32_t>(abs_start + 1);
            f.secret = std::string(token);
            f.entropy = ent;
            f.severity = Severity::Medium;
            f.confidence = confidence_of(window, lit_start + tok_start, tok_len, MatchKind::Entropy,
                                         kEntropyBase, traits);
            f.fingerprint = compute_fingerprint(f.rule_id, f.file, f.secret);
            out.push_back(std::move(f));
        }

        i = lit_end + 1;
    }
}

}  // namespace

std::string redact_secret(std::string_view secret, std::size_t visible_chars) {
    if (secret.empty()) return "";
    if (secret.size() <= visible_chars) {
        return std::string(secret.size(), '*');
    }
    std::string out;
    out.reserve(visible_chars + 4);
    out.append(secret.substr(0, visible_chars));
    out.append("****");
    return out;
}

std::vector<Finding> scan_buffer(std::string_view path, std::string_view content,
                                 const RuleSet& rules, const ScanOptions& opt) {
    ScanScratch scratch = rules.make_scratch();
    return scan_buffer(path, content, rules, opt, scratch);
}

std::vector<Finding> scan_buffer(std::string_view path, std::string_view content,
                                 const RuleSet& rules, const ScanOptions& opt,
                                 ScanScratch& scratch) {
    std::vector<Finding> findings;
    scratch.aborted_rules.clear();
    scratch.inline_ignored = 0;
    if (content.empty()) return findings;
    if (rules.is_path_allowlisted(path, scratch)) return findings;

    const auto& compiled_rules = rules.rules();
    const PathTraits traits = path_traits(path);
    std::vector<std::pair<std::size_t, std::size_t>> covered_spans;
    // Track seen (line, column, rule_id) across overlapping windows to deduplicate cleanly.
    std::unordered_set<std::uint64_t> seen_keys;

    for_each_line(content, [&](const LineSlice& line) {
        if (line.text.empty()) return;

        covered_spans.clear();
        const std::size_t findings_before = findings.size();
        const bool is_windowed = line.text.size() > opt.max_line;
        if (is_windowed) {
            seen_keys.clear();
        }

        for_each_window(line.text, opt.max_line, opt.window_overlap, [&](const WindowSlice& win) {
            // One pass over the text tells which rules can possibly match.
            auto& hits = scratch.keyword_hits;
            const bool any_hit = rules.keywords().match(win.text, hits);
            const std::size_t rule_count =
                any_hit || rules.has_keywordless_rules() ? compiled_rules.size() : 0;

            for (std::size_t r_idx = 0; r_idx < rule_count; ++r_idx) {
                const auto& cr = compiled_rules[r_idx];
                if (!cr.lower_keywords.empty() && hits[r_idx] == 0) continue;
                hits[r_idx] = 0;

                pcre2_match_data* md = scratch.match_data[r_idx].get();
                PCRE2_SIZE offset = 0;
                while (offset <= win.text.size()) {
                    const int rc =
                        pcre2_match(cr.code.get(), reinterpret_cast<PCRE2_SPTR>(win.text.data()),
                                    win.text.size(), offset, 0, md, scratch.match_ctx.get());
                    if (rc < 0) {
                        // Anything other than "no match" means the search was cut short.
                        auto& aborted = scratch.aborted_rules;
                        if (rc != PCRE2_ERROR_NOMATCH &&
                            std::find(aborted.begin(), aborted.end(), r_idx) == aborted.end()) {
                            aborted.push_back(r_idx);
                        }
                        break;
                    }

                    const PCRE2_SIZE* ovec = pcre2_get_ovector_pointer(md);
                    const PCRE2_SIZE full_start = ovec[0];
                    const PCRE2_SIZE full_end = ovec[1];

                    const int grp = cr.rule.secret_group;
                    PCRE2_SIZE sec_start = full_start;
                    PCRE2_SIZE sec_end = full_end;
                    if (grp > 0 && grp < rc && ovec[2 * grp] != PCRE2_UNSET &&
                        ovec[2 * grp + 1] != PCRE2_UNSET) {
                        sec_start = ovec[2 * grp];
                        sec_end = ovec[2 * grp + 1];
                    }

                    const std::string_view secret = win.text.substr(sec_start, sec_end - sec_start);
                    const std::size_t abs_start = win.byte_offset + sec_start;
                    const std::size_t abs_end = win.byte_offset + sec_end;

                    bool duplicate = false;
                    if (is_windowed) {
                        const std::uint64_t key =
                            (static_cast<std::uint64_t>(abs_start) << 16U) ^
                            (static_cast<std::uint64_t>(r_idx) * 2654435761ULL);
                        duplicate = !seen_keys.insert(key).second;
                    }

                    const double ent = shannon_entropy(secret);
                    const bool too_regular = cr.rule.entropy_min && ent < *cr.rule.entropy_min;
                    const bool superseded =
                        cr.generic && overlaps_any(covered_spans, abs_start, abs_end);
                    if (!duplicate && !too_regular && !superseded) {
                        // Also covers allowlisted text, so the entropy pass does not re-report it.
                        covered_spans.emplace_back(abs_start, abs_end);
                        if (!is_rule_stopword(secret, cr.lower_stopwords) &&
                            !rules.is_secret_allowlisted(secret, scratch) &&
                            !rules.is_rule_allowlisted(cr, path, secret, scratch)) {
                            Finding f;
                            f.rule_id = cr.rule.id;
                            f.file = std::string(path);
                            f.line = line.line_no;
                            f.column = static_cast<std::uint32_t>(abs_start + 1);
                            f.secret = std::string(secret);
                            f.entropy = ent;
                            f.severity = cr.rule.severity;
                            f.confidence =
                                confidence_of(win.text, sec_start, sec_end - sec_start,
                                              cr.generic ? MatchKind::Generic : MatchKind::Provider,
                                              cr.rule.confidence, traits);
                            f.fingerprint = compute_fingerprint(f.rule_id, f.file, f.secret);
                            findings.push_back(std::move(f));
                        }
                    }

                    offset = (full_end > full_start) ? full_end : (full_start + 1);
                }
            }

            if (opt.enable_entropy_pass) {
                run_entropy_pass(path, win.text, win.byte_offset, line.line_no, rules, opt, scratch,
                                 is_windowed, traits, seen_keys, covered_spans, findings);
            }
        });

        if (findings.size() > findings_before &&
            line.text.find(kIgnoreMarker) != std::string_view::npos) {
            scratch.inline_ignored += findings.size() - findings_before;
            findings.resize(findings_before);
        }
    });

    return findings;
}

}  // namespace sentinel
