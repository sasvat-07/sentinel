#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <memory>
#include <regex>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#include <re2/re2.h>

namespace {

using Clock = std::chrono::steady_clock;

double elapsed_sec(Clock::time_point t0, Clock::time_point t1) {
    return std::chrono::duration<double>(t1 - t0).count();
}

struct RuleSpec {
    const char* name;
    const char* pattern;
};

constexpr RuleSpec kRules[] = {
    {"aws-access-key-id", R"(\b((?:AKIA|ASIA)[A-Z0-9]{16})\b)"},
    {"github-pat", R"(\b(ghp_[A-Za-z0-9]{36})\b)"},
    {"pem-private-key", R"(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)"},
    {"generic-secret", R"((?i)(?:api_key|secret|token)\s*[:=]\s*['"]([A-Za-z0-9+/=_-]{20,})['"])"},
};

// Generate a ~50 MiB realistic source-code-like sample divided into lines.
std::string generate_sample(std::size_t target_bytes) {
    static constexpr std::string_view kCleanLines[] = {
        "int process_request(const Request& req, Response& res) {\n",
        "    if (!req.valid()) { return 400; }\n",
        "    std::string user = req.header(\"X-User-Id\");\n",
        "    auto result = db.query(\"SELECT id, name FROM accounts WHERE active = 1\");\n",
        "    for (const auto& row : result) { res.append(row.name); }\n",
        "    // Ordinary comment about configuration and runtime behavior\n",
        "    const double timeout_seconds = 30.0;\n",
        "    logger.debug(\"handled request bytes={} status=200\", req.size());\n",
        "    return 200;\n",
        "}\n",
        "export function computeDigest(payload: string): string {\n",
        "  const normalized = payload.trim().toLowerCase();\n",
        "  return hashHex(normalized).slice(0, 32);\n",
        "}\n",
    };
    static constexpr std::string_view kSecretLines[] = {
        "const char* aws_example = \"AKIAIOSFODNN7EXAMPLE\";\n",
        "const char* gh_example = \"ghp_0123456789abcdefghijklmnopqrstuvwxyz\";\n",
        "-----BEGIN RSA PRIVATE KEY-----\n",  // sentinel:ignore (header only, no key)
        "api_key = \"aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789+/==\"\n",
    };

    std::string buf;
    buf.reserve(target_bytes + 256);
    std::size_t line_idx = 0;
    while (buf.size() < target_bytes) {
        if (line_idx % 2000 == 17) {
            buf.append(kSecretLines[(line_idx / 2000) % std::size(kSecretLines)]);
        } else {
            buf.append(kCleanLines[line_idx % std::size(kCleanLines)]);
        }
        ++line_idx;
    }
    return buf;
}

std::vector<std::string_view> split_lines(std::string_view data) {
    std::vector<std::string_view> lines;
    lines.reserve(data.size() / 45);
    const char* p = data.data();
    const char* end = p + data.size();
    while (p < end) {
        const char* nl =
            static_cast<const char*>(std::memchr(p, '\n', static_cast<std::size_t>(end - p)));
        if (!nl) {
            lines.emplace_back(p, static_cast<std::size_t>(end - p));
            break;
        }
        lines.emplace_back(p, static_cast<std::size_t>(nl - p));
        p = nl + 1;
    }
    return lines;
}

struct Chunk {
    std::size_t begin;
    std::size_t end;
};

std::vector<Chunk> make_chunks(std::size_t n_lines, int threads) {
    std::vector<Chunk> chunks;
    chunks.reserve(static_cast<std::size_t>(threads));
    const std::size_t base = n_lines / static_cast<std::size_t>(threads);
    const std::size_t rem = n_lines % static_cast<std::size_t>(threads);
    std::size_t off = 0;
    for (int t = 0; t < threads; ++t) {
        const std::size_t sz = base + (static_cast<std::size_t>(t) < rem ? 1 : 0);
        chunks.push_back({off, off + sz});
        off += sz;
    }
    return chunks;
}

void print_row(const char* label, int threads, double mib, double sec, std::size_t matches) {
    std::cout << std::left << std::setw(24) << label << " threads=" << threads
              << "  time=" << std::fixed << std::setprecision(4) << sec << "s"
              << "  throughput=" << std::setprecision(1) << std::setw(8) << (mib / sec) << " MiB/s"
              << "  matches=" << matches << "\n";
}

// --- RE2 ---
void bench_re2_shared(const std::vector<std::string_view>& lines, double mib, int threads) {
    std::vector<std::unique_ptr<re2::RE2>> compiled;
    for (const auto& r : kRules) {
        re2::RE2::Options opts;
        opts.set_log_errors(false);
        compiled.push_back(std::make_unique<re2::RE2>(r.pattern, opts));
    }

    auto chunks = make_chunks(lines.size(), threads);
    std::vector<std::size_t> counts(static_cast<std::size_t>(threads), 0);

    auto t0 = Clock::now();
    std::vector<std::thread> pool;
    for (int t = 0; t < threads; ++t) {
        pool.emplace_back([&, t]() {
            std::size_t local = 0;
            for (std::size_t i = chunks[static_cast<std::size_t>(t)].begin;
                 i < chunks[static_cast<std::size_t>(t)].end; ++i) {
                const auto sv = lines[i];
                const re2::StringPiece input(sv.data(), sv.size());
                for (const auto& re : compiled) {
                    re2::StringPiece cursor = input;
                    while (re2::RE2::FindAndConsume(&cursor, *re)) {
                        ++local;
                    }
                }
            }
            counts[static_cast<std::size_t>(t)] = local;
        });
    }
    for (auto& th : pool) th.join();
    auto t1 = Clock::now();

    std::size_t total = 0;
    for (auto c : counts) total += c;
    print_row("RE2 (shared)", threads, mib, elapsed_sec(t0, t1), total);
}

void bench_re2_per_thread(const std::vector<std::string_view>& lines, double mib, int threads) {
    std::vector<std::vector<std::unique_ptr<re2::RE2>>> per_thread(
        static_cast<std::size_t>(threads));
    for (int t = 0; t < threads; ++t) {
        for (const auto& r : kRules) {
            re2::RE2::Options opts;
            opts.set_log_errors(false);
            per_thread[static_cast<std::size_t>(t)].push_back(
                std::make_unique<re2::RE2>(r.pattern, opts));
        }
    }

    auto chunks = make_chunks(lines.size(), threads);
    std::vector<std::size_t> counts(static_cast<std::size_t>(threads), 0);

    auto t0 = Clock::now();
    std::vector<std::thread> pool;
    for (int t = 0; t < threads; ++t) {
        pool.emplace_back([&, t]() {
            std::size_t local = 0;
            const auto& compiled = per_thread[static_cast<std::size_t>(t)];
            for (std::size_t i = chunks[static_cast<std::size_t>(t)].begin;
                 i < chunks[static_cast<std::size_t>(t)].end; ++i) {
                const auto sv = lines[i];
                const re2::StringPiece input(sv.data(), sv.size());
                for (const auto& re : compiled) {
                    re2::StringPiece cursor = input;
                    while (re2::RE2::FindAndConsume(&cursor, *re)) {
                        ++local;
                    }
                }
            }
            counts[static_cast<std::size_t>(t)] = local;
        });
    }
    for (auto& th : pool) th.join();
    auto t1 = Clock::now();

    std::size_t total = 0;
    for (auto c : counts) total += c;
    print_row("RE2 (per-thread)", threads, mib, elapsed_sec(t0, t1), total);
}

// --- PCRE2-JIT ---
struct Pcre2CodeDeleter {
    void operator()(pcre2_code* p) const {
        if (p) pcre2_code_free(p);
    }
};
struct Pcre2MatchDataDeleter {
    void operator()(pcre2_match_data* p) const {
        if (p) pcre2_match_data_free(p);
    }
};

void bench_pcre2_jit(const std::vector<std::string_view>& lines, double mib, int threads) {
    std::vector<std::unique_ptr<pcre2_code, Pcre2CodeDeleter>> compiled;
    for (const auto& r : kRules) {
        int errcode = 0;
        PCRE2_SIZE erroff = 0;
        pcre2_code* re =
            pcre2_compile(reinterpret_cast<PCRE2_SPTR>(r.pattern), PCRE2_ZERO_TERMINATED,
                          PCRE2_UTF | PCRE2_UCP, &errcode, &erroff, nullptr);
        if (!re) {
            std::cerr << "PCRE2 compile failed for " << r.name << "\n";
            std::exit(1);
        }
        pcre2_jit_compile(re, PCRE2_JIT_COMPLETE);
        compiled.emplace_back(re);
    }

    auto chunks = make_chunks(lines.size(), threads);
    std::vector<std::size_t> counts(static_cast<std::size_t>(threads), 0);

    auto t0 = Clock::now();
    std::vector<std::thread> pool;
    for (int t = 0; t < threads; ++t) {
        pool.emplace_back([&, t]() {
            std::vector<std::unique_ptr<pcre2_match_data, Pcre2MatchDataDeleter>> md;
            for (const auto& re : compiled) {
                md.emplace_back(pcre2_match_data_create_from_pattern(re.get(), nullptr));
            }
            std::size_t local = 0;
            for (std::size_t i = chunks[static_cast<std::size_t>(t)].begin;
                 i < chunks[static_cast<std::size_t>(t)].end; ++i) {
                const auto sv = lines[i];
                for (std::size_t r = 0; r < compiled.size(); ++r) {
                    PCRE2_SIZE offset = 0;
                    while (offset <= sv.size()) {
                        const int rc = pcre2_jit_match(compiled[r].get(),
                                                       reinterpret_cast<PCRE2_SPTR>(sv.data()),
                                                       sv.size(), offset, 0, md[r].get(), nullptr);
                        if (rc < 0) break;
                        const PCRE2_SIZE* ovec = pcre2_get_ovector_pointer(md[r].get());
                        ++local;
                        offset = ovec[1] > ovec[0] ? ovec[1] : ovec[0] + 1;
                    }
                }
            }
            counts[static_cast<std::size_t>(t)] = local;
        });
    }
    for (auto& th : pool) th.join();
    auto t1 = Clock::now();

    std::size_t total = 0;
    for (auto c : counts) total += c;
    print_row("PCRE2-JIT (per-thr md)", threads, mib, elapsed_sec(t0, t1), total);
}

// --- std::regex (subset scaled down if slow, note: std::regex lacks (?i) inline flag) ---
void bench_std_regex(const std::vector<std::string_view>& lines, double mib_total, int threads) {
    // Use 1/10 of lines so benchmark completes quickly, then extrapolate honestly and note it.
    const std::size_t sample_lines = std::min<std::size_t>(lines.size(), lines.size() / 10);
    std::vector<std::string_view> sub(lines.begin(),
                                      lines.begin() + static_cast<std::ptrdiff_t>(sample_lines));
    std::size_t bytes = 0;
    for (auto sv : sub) bytes += sv.size() + 1;
    const double mib = static_cast<double>(bytes) / (1024.0 * 1024.0);
    (void)mib_total;

    std::vector<std::regex> compiled;
    compiled.emplace_back(R"(\b((?:AKIA|ASIA)[A-Z0-9]{16})\b)",
                          std::regex::ECMAScript | std::regex::optimize);
    compiled.emplace_back(R"(\b(ghp_[A-Za-z0-9]{36})\b)",
                          std::regex::ECMAScript | std::regex::optimize);
    compiled.emplace_back(R"(-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----)",
                          std::regex::ECMAScript | std::regex::optimize);
    compiled.emplace_back(R"((?:api_key|secret|token)\s*[:=]\s*['"]([A-Za-z0-9+/=_-]{20,})['"])",
                          std::regex::ECMAScript | std::regex::icase | std::regex::optimize);

    auto chunks = make_chunks(sub.size(), threads);
    std::vector<std::size_t> counts(static_cast<std::size_t>(threads), 0);

    auto t0 = Clock::now();
    std::vector<std::thread> pool;
    for (int t = 0; t < threads; ++t) {
        pool.emplace_back([&, t]() {
            std::size_t local = 0;
            std::match_results<std::string_view::const_iterator> m;
            for (std::size_t i = chunks[static_cast<std::size_t>(t)].begin;
                 i < chunks[static_cast<std::size_t>(t)].end; ++i) {
                const auto sv = sub[i];
                for (const auto& re : compiled) {
                    auto it = sv.cbegin();
                    while (std::regex_search(it, sv.cend(), m, re)) {
                        ++local;
                        it = m[0].second;
                    }
                }
            }
            counts[static_cast<std::size_t>(t)] = local;
        });
    }
    for (auto& th : pool) th.join();
    auto t1 = Clock::now();

    std::size_t total = 0;
    for (auto c : counts) total += c;
    print_row("std::regex (5 MiB sub)", threads, mib, elapsed_sec(t0, t1), total);
}

void test_redos() {
    const std::string evil(28, 'a');
    const std::string input = evil + "!";
    std::cout << "\n--- ReDoS test: (a+)+$ on 28*'a' + '!' ---\n";

    // RE2 (guaranteed linear time)
    {
        re2::RE2 re("(a+)+$");
        auto t0 = Clock::now();
        bool m = re2::RE2::PartialMatch(input, re);
        auto t1 = Clock::now();
        std::cout << "RE2:       matched=" << m << " time=" << std::fixed << std::setprecision(6)
                  << elapsed_sec(t0, t1) * 1e3 << " ms\n";
    }
    // PCRE2-JIT with match_limit
    {
        int errcode = 0;
        PCRE2_SIZE erroff = 0;
        pcre2_code* re = pcre2_compile(reinterpret_cast<PCRE2_SPTR>("(a+)+$"),
                                       PCRE2_ZERO_TERMINATED, 0, &errcode, &erroff, nullptr);
        pcre2_jit_compile(re, PCRE2_JIT_COMPLETE);
        pcre2_match_data* md = pcre2_match_data_create_from_pattern(re, nullptr);
        pcre2_match_context* ctx = pcre2_match_context_create(nullptr);
        pcre2_set_match_limit(ctx, 100000);
        auto t0 = Clock::now();
        int rc = pcre2_jit_match(re, reinterpret_cast<PCRE2_SPTR>(input.data()), input.size(), 0, 0,
                                 md, ctx);
        auto t1 = Clock::now();
        std::cout << "PCRE2-JIT: rc=" << rc << " (limit=-47) time=" << std::fixed
                  << std::setprecision(6) << elapsed_sec(t0, t1) * 1e3 << " ms\n";
        pcre2_match_context_free(ctx);
        pcre2_match_data_free(md);
        pcre2_code_free(re);
    }
    // std::regex (exponential backtracking — cap length to 22 to avoid hanging forever)
    {
        const std::string shorter(22, 'a');
        const std::string short_input = shorter + "!";
        std::regex re("(a+)+$");
        auto t0 = Clock::now();
        bool m = std::regex_search(short_input, re);
        auto t1 = Clock::now();
        std::cout << "std::regex (22*'a'+'!'): matched=" << m << " time=" << std::fixed
                  << std::setprecision(3) << elapsed_sec(t0, t1) * 1e3 << " ms (exponential!)\n";
    }
}

void test_syntax() {
    std::cout << "\n--- Syntax compatibility (Gitleaks-style features) ---\n";
    const char* tests[] = {
        R"((?i)aws_secret_access_key)",
        R"((?<=bearer )[a-z0-9]{10})",
        R"((?!example)[a-z]{8})",
        R"((['"])secret\1)",
    };
    const char* labels[] = {"inline (?i)", "lookbehind (?<=)", "lookahead (?!)", "backref \\1"};
    for (std::size_t i = 0; i < std::size(tests); ++i) {
        re2::RE2::Options opts;
        opts.set_log_errors(false);
        re2::RE2 re(tests[i], opts);
        int err = 0;
        PCRE2_SIZE off = 0;
        pcre2_code* p = pcre2_compile(reinterpret_cast<PCRE2_SPTR>(tests[i]), PCRE2_ZERO_TERMINATED,
                                      PCRE2_UTF, &err, &off, nullptr);
        std::cout << std::left << std::setw(20) << labels[i] << " RE2=" << (re.ok() ? "yes" : "no ")
                  << "  PCRE2=" << (p ? "yes" : "no") << "\n";
        if (p) pcre2_code_free(p);
    }
}

}  // namespace

int main() {
    constexpr std::size_t kTarget = 50ULL * 1024ULL * 1024ULL;
    auto sample = generate_sample(kTarget);
    const double mib = static_cast<double>(sample.size()) / (1024.0 * 1024.0);
    auto lines = split_lines(sample);
    std::cout << "Sample: " << std::fixed << std::setprecision(2) << mib << " MiB, " << lines.size()
              << " lines\n\n";

    for (int t : {1, 2, 4, 8}) {
        bench_re2_shared(lines, mib, t);
    }
    std::cout << "\n";
    for (int t : {1, 2, 4, 8}) {
        bench_re2_per_thread(lines, mib, t);
    }
    std::cout << "\n";
    for (int t : {1, 2, 4, 8}) {
        bench_pcre2_jit(lines, mib, t);
    }
    std::cout << "\n";
    for (int t : {1, 2, 4, 8}) {
        bench_std_regex(lines, mib, t);
    }

    test_redos();
    test_syntax();
    return 0;
}
