#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "sentinel/core/finding.hpp"
#include "sentinel/core/result.hpp"
#include "sentinel/detector/keyword_matcher.hpp"

struct pcre2_real_code_8;
struct pcre2_real_match_data_8;
struct pcre2_real_match_context_8;

namespace sentinel {

struct Pcre2CodeDeleter {
    void operator()(pcre2_real_code_8* p) const noexcept;
};

struct Pcre2MatchDataDeleter {
    void operator()(pcre2_real_match_data_8* p) const noexcept;
};

struct Pcre2MatchContextDeleter {
    void operator()(pcre2_real_match_context_8* p) const noexcept;
};

// Simple container holding one instance per worker thread (prepared before parallel region).
template <typename T>
class PerThread {
   public:
    PerThread() = default;
    void resize(std::size_t n) { items_.resize(n); }
    std::size_t size() const noexcept { return items_.size(); }
    T& at(std::size_t idx) { return items_.at(idx); }
    const T& at(std::size_t idx) const { return items_.at(idx); }

   private:
    std::vector<T> items_;
};

// Mutable per-thread regex scratch state (never shared across threads).
struct ScanScratch {
    std::vector<std::unique_ptr<pcre2_real_match_data_8, Pcre2MatchDataDeleter>> match_data;
    std::unique_ptr<pcre2_real_match_context_8, Pcre2MatchContextDeleter> match_ctx;

    // Indices of rules whose matching was aborted (match/depth/heap/JIT-stack limit) during the
    // last scan_buffer() call. Such rules may have missed a secret, so callers must report them.
    std::vector<std::size_t> aborted_rules;

    std::vector<std::uint8_t> keyword_hits;  // one entry per rule, reused for every line
    std::uint64_t inline_ignored = 0;        // set by the last scan_buffer() call

    void prepare(const std::vector<struct CompiledRule>& rules);
};

struct CompiledRule {
    Rule rule;
    std::vector<std::string> lower_keywords;
    bool generic = false;
    std::vector<std::unique_ptr<pcre2_real_code_8, Pcre2CodeDeleter>> allow_paths;
    std::vector<std::unique_ptr<pcre2_real_code_8, Pcre2CodeDeleter>> allow_regexes;
    std::vector<std::string> lower_stopwords;
    std::unique_ptr<pcre2_real_code_8, Pcre2CodeDeleter> code;
    bool jit_enabled = false;
};

struct Allowlist {
    std::vector<std::string> path_patterns;
    std::vector<std::string> regex_patterns;
    std::vector<std::string> stopwords;  // stored lowercase
    std::vector<std::unique_ptr<pcre2_real_code_8, Pcre2CodeDeleter>> compiled_paths;
    std::vector<std::unique_ptr<pcre2_real_code_8, Pcre2CodeDeleter>> compiled_regexes;
};

// Immutable after build(). All methods invoked during scanning are const and thread-safe.
class RuleSet {
   public:
    RuleSet() = default;
    RuleSet(RuleSet&&) noexcept = default;
    RuleSet& operator=(RuleSet&&) noexcept = default;
    RuleSet(const RuleSet&) = delete;
    RuleSet& operator=(const RuleSet&) = delete;

    static Result<RuleSet> compile(std::vector<Rule> rules, Allowlist allowlist = {});

    // Specific rules first, generic rules last.
    const std::vector<CompiledRule>& rules() const noexcept { return rules_; }
    const KeywordMatcher& keywords() const noexcept { return keywords_; }
    bool has_keywordless_rules() const noexcept { return has_keywordless_rules_; }
    const Allowlist& allowlist() const noexcept { return allowlist_; }

    // Create a fresh ScanScratch for this RuleSet (thread-safe; const).
    ScanScratch make_scratch() const;

    // Match helper using caller-owned match data/context.
    bool is_path_allowlisted(std::string_view path, ScanScratch& scratch) const;
    bool is_secret_allowlisted(std::string_view secret, ScanScratch& scratch) const;
    bool is_rule_allowlisted(const CompiledRule& rule, std::string_view path,
                             std::string_view secret, ScanScratch& scratch) const;

    static constexpr std::uint32_t kDefaultMatchLimit = 100000;
    static constexpr std::uint32_t kDefaultDepthLimit = 10000;

   private:
    std::vector<CompiledRule> rules_;
    Allowlist allowlist_;
    KeywordMatcher keywords_;
    bool has_keywordless_rules_ = false;
};

}  // namespace sentinel
