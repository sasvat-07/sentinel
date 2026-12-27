#pragma once

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace sentinel {

enum class Severity { Low, Medium, High, Critical };

constexpr std::string_view to_string(Severity s) {
    switch (s) {
        case Severity::Low:
            return "low";
        case Severity::Medium:
            return "medium";
        case Severity::High:
            return "high";
        case Severity::Critical:
            return "critical";
    }
    return "high";
}

constexpr std::optional<Severity> severity_from_string(std::string_view text) {
    for (const Severity s : {Severity::Low, Severity::Medium, Severity::High, Severity::Critical}) {
        if (text == to_string(s)) return s;
    }
    return std::nullopt;
}

struct Rule {
    std::string id;
    std::string description;
    std::string regex;
    int secret_group = 0;  // 0 = whole match
    std::vector<std::string> keywords;
    std::vector<std::string> stopwords;
    std::vector<std::string> tags;
    std::optional<double> entropy_min;
    Severity severity = Severity::High;
    double confidence = 1.0;                 // before context adjustments
    std::vector<std::string> allow_paths;    // per-rule allowlist (regexes)
    std::vector<std::string> allow_regexes;  // matched against the secret

    // Generic rules rely on the variable name, not on a credential format. They run last and give
    // way to any specific rule that matched the same text.
    bool is_generic() const {
        for (const auto& t : tags) {
            if (t == "generic") return true;
        }
        return false;
    }
};

struct Finding {
    std::string rule_id;
    std::string file;
    std::string fingerprint;  // sha256(rule | file | secret)
    std::uint32_t line = 0;
    std::uint32_t column = 0;
    std::string secret;  // raw; redact at report time
    double entropy = 0.0;
    Severity severity = Severity::High;
    double confidence = 1.0;
};

// Decides which findings fail a scan (and block a commit). The rest are only reported.
struct FailPolicy {
    Severity fail_on = Severity::Medium;
    double min_confidence = 0.5;

    bool blocks(const Finding& f) const {
        return f.severity >= fail_on && f.confidence >= min_confidence;
    }
};

struct ScanError {
    std::string file;
    std::string message;
};

// Inclusive, 1-based.
struct LineRange {
    std::uint32_t first = 0;
    std::uint32_t last = 0;
};

struct FileTask {
    std::filesystem::path path;  // filesystem path to open
    std::string display_path;    // normalized relative path for reporting/fingerprints
    std::uint64_t size = 0;
    std::optional<std::string> content = std::nullopt;  // scanned instead of reading `path`
    // Report only findings on these lines (sorted). Unset means the whole file.
    std::optional<std::vector<LineRange>> only_lines = std::nullopt;
};

struct ScanOptions {
    std::uint64_t max_bytes = 10ULL * 1024ULL * 1024ULL;  // 10 MiB default
    std::size_t max_line = 64ULL * 1024ULL;               // 64 KiB window
    std::size_t window_overlap = 256;                     // 256 B overlap
    std::size_t entropy_min_len = 20;
    double entropy_base64_threshold = 4.5;
    double entropy_hex_threshold = 3.0;
    bool enable_entropy_pass = true;
    int workers = 0;               // 0 = automatic
    long parallel_min_files = 16;  // scans of this many files or fewer stay serial
    bool follow_symlinks = false;
    bool strict = false;  // Exit 2 on scan errors even with no findings
    std::vector<std::string> extra_excludes;
};

struct StageTimings {
    double discover_s = 0.0;
    double sort_s = 0.0;
    double scan_s = 0.0;
    double merge_sort_s = 0.0;
    double report_s = 0.0;
    double busy_max_s = 0.0;   // busiest thread
    double busy_mean_s = 0.0;  // mean over the team; max/mean is the load imbalance
    int threads = 1;           // team size requested for the scan stage
    double total_s = 0.0;
};

struct ScanResult {
    std::vector<Finding> findings;
    std::vector<ScanError> errors;
    std::uint64_t files_discovered = 0;
    std::uint64_t files_scanned = 0;
    std::uint64_t files_skipped = 0;
    std::uint64_t bytes_scanned = 0;
    std::uint64_t baseline_suppressed = 0;
    std::uint64_t inline_ignored = 0;  // findings on lines marked "sentinel:ignore"
    bool interrupted = false;
    StageTimings timings;
};

class StopFlag {
   public:
    static_assert(std::atomic<bool>::is_always_lock_free,
                  "StopFlag requires a lock-free std::atomic<bool>");

    void request() noexcept { flag_.store(true, std::memory_order_relaxed); }
    bool requested() const noexcept { return flag_.load(std::memory_order_relaxed); }
    void reset() noexcept { flag_.store(false, std::memory_order_relaxed); }

   private:
    std::atomic<bool> flag_{false};
};

// Deterministic ordering: (file, line, column, rule_id, fingerprint)
void sort_findings(std::vector<Finding>& findings);

// Deterministic ordering: (file, message)
void sort_errors(std::vector<ScanError>& errors);

}  // namespace sentinel
