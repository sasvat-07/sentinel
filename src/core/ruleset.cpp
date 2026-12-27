#include "sentinel/core/ruleset.hpp"

#include <pcre2.h>

#include <algorithm>
#include <cctype>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace sentinel {
namespace {

std::string to_lower_copy(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

Result<std::unique_ptr<pcre2_real_code_8, Pcre2CodeDeleter>> compile_pcre2(
    const std::string& pattern, bool& out_jit) {
    out_jit = false;
    int errcode = 0;
    PCRE2_SIZE erroffset = 0;
    pcre2_code* raw =
        pcre2_compile(reinterpret_cast<PCRE2_SPTR>(pattern.data()), pattern.size(),
                      PCRE2_UTF | PCRE2_MATCH_INVALID_UTF, &errcode, &erroffset, nullptr);
    if (!raw) {
        PCRE2_UCHAR msg[256];
        pcre2_get_error_message(errcode, msg, sizeof(msg));
        return Result<std::unique_ptr<pcre2_real_code_8, Pcre2CodeDeleter>>::err(
            "regex compile error at offset " + std::to_string(erroffset) + ": " +
                reinterpret_cast<const char*>(msg),
            errcode);
    }

    std::unique_ptr<pcre2_real_code_8, Pcre2CodeDeleter> code(raw);
    if (pcre2_jit_compile(code.get(), PCRE2_JIT_COMPLETE) == 0) {
        out_jit = true;
    }
    return Result<std::unique_ptr<pcre2_real_code_8, Pcre2CodeDeleter>>::ok(std::move(code));
}

bool match_any_compiled(
    const std::vector<std::unique_ptr<pcre2_real_code_8, Pcre2CodeDeleter>>& patterns,
    std::string_view text, pcre2_match_context* ctx) {
    if (patterns.empty()) return false;
    for (const auto& code : patterns) {
        pcre2_match_data* md = pcre2_match_data_create_from_pattern(code.get(), nullptr);
        if (!md) continue;
        const int rc = pcre2_match(code.get(), reinterpret_cast<PCRE2_SPTR>(text.data()),
                                   text.size(), 0, 0, md, ctx);
        pcre2_match_data_free(md);
        if (rc >= 0) return true;
    }
    return false;
}

}  // namespace

void sort_findings(std::vector<Finding>& findings) {
    std::sort(findings.begin(), findings.end(), [](const Finding& a, const Finding& b) {
        if (a.file != b.file) return a.file < b.file;
        if (a.line != b.line) return a.line < b.line;
        if (a.column != b.column) return a.column < b.column;
        if (a.rule_id != b.rule_id) return a.rule_id < b.rule_id;
        return a.fingerprint < b.fingerprint;
    });
}

void sort_errors(std::vector<ScanError>& errors) {
    std::sort(errors.begin(), errors.end(), [](const ScanError& a, const ScanError& b) {
        if (a.file != b.file) return a.file < b.file;
        return a.message < b.message;
    });
}

void Pcre2CodeDeleter::operator()(pcre2_real_code_8* p) const noexcept {
    if (p) pcre2_code_free(p);
}

void Pcre2MatchDataDeleter::operator()(pcre2_real_match_data_8* p) const noexcept {
    if (p) pcre2_match_data_free(p);
}

void Pcre2MatchContextDeleter::operator()(pcre2_real_match_context_8* p) const noexcept {
    if (p) pcre2_match_context_free(p);
}

void ScanScratch::prepare(const std::vector<CompiledRule>& rules) {
    match_data.clear();
    match_data.reserve(rules.size());
    for (const auto& r : rules) {
        match_data.emplace_back(pcre2_match_data_create_from_pattern(r.code.get(), nullptr));
    }
    keyword_hits.assign(rules.size(), 0);
    match_ctx.reset(pcre2_match_context_create(nullptr));
    if (match_ctx) {
        pcre2_set_match_limit(match_ctx.get(), RuleSet::kDefaultMatchLimit);
        pcre2_set_depth_limit(match_ctx.get(), RuleSet::kDefaultDepthLimit);
    }
}

Result<RuleSet> RuleSet::compile(std::vector<Rule> rules, Allowlist allowlist) {
    RuleSet rs;
    rs.rules_.reserve(rules.size());
    std::stable_partition(rules.begin(), rules.end(),
                          [](const Rule& r) { return !r.is_generic(); });
    for (auto& rule : rules) {
        bool jit = false;
        auto compiled = compile_pcre2(rule.regex, jit);
        if (!compiled) {
            return Result<RuleSet>::err("rule '" + rule.id + "': " + compiled.error().message,
                                        compiled.error().code);
        }

        // Validate secret_group index against compiled capture count.
        std::uint32_t capture_count = 0;
        pcre2_pattern_info(compiled.value().get(), PCRE2_INFO_CAPTURECOUNT, &capture_count);
        if (rule.secret_group < 0 ||
            static_cast<std::uint32_t>(rule.secret_group) > capture_count) {
            return Result<RuleSet>::err("rule '" + rule.id + "': invalid secret_group " +
                                        std::to_string(rule.secret_group) + " (capture count is " +
                                        std::to_string(capture_count) + ")");
        }

        CompiledRule cr;
        cr.lower_keywords.reserve(rule.keywords.size());
        for (const auto& kw : rule.keywords) {
            cr.lower_keywords.push_back(to_lower_copy(kw));
        }
        cr.lower_stopwords.reserve(rule.stopwords.size());
        for (const auto& sw : rule.stopwords) {
            cr.lower_stopwords.push_back(to_lower_copy(sw));
        }
        for (const auto& [patterns, out] : {std::pair{&rule.allow_paths, &cr.allow_paths},
                                            std::pair{&rule.allow_regexes, &cr.allow_regexes}}) {
            for (const auto& pattern : *patterns) {
                bool allow_jit = false;
                auto allow = compile_pcre2(pattern, allow_jit);
                if (!allow) {
                    return Result<RuleSet>::err(
                        "rule '" + rule.id + "': allowlist: " + allow.error().message,
                        allow.error().code);
                }
                out->push_back(std::move(allow.value()));
            }
        }
        cr.generic = rule.is_generic();
        cr.rule = std::move(rule);
        cr.code = std::move(compiled.value());
        cr.jit_enabled = jit;
        rs.rules_.push_back(std::move(cr));
    }

    std::vector<std::vector<std::string>> groups;
    groups.reserve(rs.rules_.size());
    for (const auto& cr : rs.rules_) {
        groups.push_back(cr.lower_keywords);
        if (cr.lower_keywords.empty()) rs.has_keywordless_rules_ = true;
    }
    rs.keywords_ = KeywordMatcher(groups);

    rs.allowlist_.path_patterns = std::move(allowlist.path_patterns);
    rs.allowlist_.regex_patterns = std::move(allowlist.regex_patterns);
    rs.allowlist_.stopwords.reserve(allowlist.stopwords.size());
    for (const auto& sw : allowlist.stopwords) {
        rs.allowlist_.stopwords.push_back(to_lower_copy(sw));
    }
    for (const auto& pat : rs.allowlist_.path_patterns) {
        bool jit = false;
        auto compiled = compile_pcre2(pat, jit);
        if (!compiled) {
            return Result<RuleSet>::err(
                "allowlist path pattern '" + pat + "': " + compiled.error().message,
                compiled.error().code);
        }
        rs.allowlist_.compiled_paths.push_back(std::move(compiled.value()));
    }
    for (const auto& pat : rs.allowlist_.regex_patterns) {
        bool jit = false;
        auto compiled = compile_pcre2(pat, jit);
        if (!compiled) {
            return Result<RuleSet>::err(
                "allowlist regex pattern '" + pat + "': " + compiled.error().message,
                compiled.error().code);
        }
        rs.allowlist_.compiled_regexes.push_back(std::move(compiled.value()));
    }

    return Result<RuleSet>::ok(std::move(rs));
}

ScanScratch RuleSet::make_scratch() const {
    ScanScratch scratch;
    scratch.prepare(rules_);
    return scratch;
}

bool RuleSet::is_path_allowlisted(std::string_view path, ScanScratch& scratch) const {
    return match_any_compiled(allowlist_.compiled_paths, path, scratch.match_ctx.get());
}

bool RuleSet::is_secret_allowlisted(std::string_view secret, ScanScratch& scratch) const {
    if (!allowlist_.stopwords.empty()) {
        const std::string lower = to_lower_copy(secret);
        for (const auto& sw : allowlist_.stopwords) {
            if (!sw.empty() && lower.find(sw) != std::string::npos) return true;
        }
    }
    return match_any_compiled(allowlist_.compiled_regexes, secret, scratch.match_ctx.get());
}

bool RuleSet::is_rule_allowlisted(const CompiledRule& rule, std::string_view path,
                                  std::string_view secret, ScanScratch& scratch) const {
    return match_any_compiled(rule.allow_paths, path, scratch.match_ctx.get()) ||
           match_any_compiled(rule.allow_regexes, secret, scratch.match_ctx.get());
}

}  // namespace sentinel
