#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <CLI/CLI.hpp>
#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

#include "sentinel/core/baseline.hpp"
#include "sentinel/core/config.hpp"
#include "sentinel/core/finding.hpp"
#include "sentinel/core/parallel.hpp"
#include "sentinel/core/rules_lint.hpp"
#include "sentinel/core/ruleset.hpp"
#include "sentinel/git/git_utils.hpp"
#include "sentinel/git/hook_install.hpp"
#include "sentinel/report/json_reporter.hpp"
#include "sentinel/report/sarif_reporter.hpp"
#include "sentinel/report/text_reporter.hpp"
#include "sentinel/scanner/file_discovery.hpp"
#include "sentinel/scanner/parallel_scan.hpp"

namespace {

sentinel::StopFlag g_stop_flag;

void handle_signal(int /*sig*/) {
    g_stop_flag.request();
}

constexpr int kExitClean = 0;
constexpr int kExitFindings = 1;
constexpr int kExitError = 2;
constexpr int kExitInterrupted = 130;

// Reports list where secrets are, so the file is readable by its owner only.
bool write_private_file(const std::string& path, const std::string& text) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    struct stat st{};
    // An existing file keeps its old mode unless tightened; leave devices and pipes alone.
    bool ok = ::fstat(fd, &st) == 0 && (!S_ISREG(st.st_mode) || ::fchmod(fd, 0600) == 0);
    std::size_t done = 0;
    while (ok && done < text.size()) {
        const ssize_t n = ::write(fd, text.data() + done, text.size() - done);
        if (n > 0) {
            done += static_cast<std::size_t>(n);
        } else if (n < 0 && errno != EINTR) {
            ok = false;
        }
    }
    return ::close(fd) == 0 && ok;
}

int run_rules_lint(const std::vector<std::string>& files) {
    std::vector<std::string> problems;
    std::size_t count = 0;
    const auto check = [&](const sentinel::Result<sentinel::Config>& cfg) {
        if (!cfg) {
            problems.push_back(cfg.error().message);
            return;
        }
        count += cfg.value().rules.size();
        const auto& warnings = cfg.value().warnings;
        problems.insert(problems.end(), warnings.begin(), warnings.end());
        const auto found = sentinel::lint_rules(cfg.value().rules);
        problems.insert(problems.end(), found.begin(), found.end());
    };
    if (files.empty()) {
        check(sentinel::parse_config(sentinel::embedded_default_config(), "built-in rules"));
    }
    for (const auto& file : files) check(sentinel::load_config_file(file));
    for (const auto& p : problems) std::cerr << "error: " << p << "\n";
    if (!problems.empty()) return kExitError;
    std::cout << count << " rule(s) OK\n";
    return kExitClean;
}

int run_hook_install() {
    std::error_code ec;
    const auto self = std::filesystem::read_symlink("/proc/self/exe", ec);
    const auto res = sentinel::install_hook(std::filesystem::current_path(), self);
    if (!res) {
        std::cerr << "error: " << res.error().message << "\n";
        return kExitError;
    }
    std::cout << "Installed pre-commit hook: " << res.value().string() << "\n";
    return kExitClean;
}

int run_hook_remove() {
    const auto res = sentinel::remove_hook(std::filesystem::current_path());
    if (!res) {
        std::cerr << "error: " << res.error().message << "\n";
        return kExitError;
    }
    if (res.value().empty()) {
        std::cout << "No Sentinel hook is installed.\n";
    } else {
        std::cout << "Removed Sentinel from " << res.value().string() << "\n";
    }
    return kExitClean;
}

}  // namespace

int main(int argc, char** argv) {
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    CLI::App app{"Sentinel — C++20 parallel secrets scanner (OpenMP edition)", "sentinel"};
    app.set_version_flag("--version", SENTINEL_VERSION);
    app.require_subcommand(1);

    auto* scan_cmd = app.add_subcommand("scan", "Scan files or directories for hardcoded secrets");

    std::string target_path = ".";
    std::string format = "text";
    double max_size_mb = 10.0;
    std::vector<std::string> excludes;
    std::string config_file;
    std::string baseline_file;
    std::string baseline_write_file;
    std::string output_file;
    std::string fail_on = "medium";
    double min_confidence = 0.5;
    int workers = 0;
    bool timing = false;
    bool verbose = false;
    bool no_redact = false;
    bool strict = false;
    bool staged = false;
    bool hook = false;
    bool no_entropy = false;

    scan_cmd->add_option("path", target_path, "File or directory path to scan")->default_val(".");
    scan_cmd->add_option("--format", format, "Output format (text|json|sarif)")
        ->check(CLI::IsMember({"text", "json", "sarif"}))
        ->default_val("text");
    auto* max_size_opt =
        scan_cmd->add_option("--max-size", max_size_mb, "Maximum file size to scan in MiB")
            ->check(CLI::Range(1e-6, 1048576.0))
            ->default_val(10.0);
    scan_cmd->add_option("--exclude", excludes, "Extra glob/substring pattern to exclude");
    scan_cmd->add_option("--config", config_file,
                         "Config file to use instead of the repository's sentinel.toml");
    auto* staged_opt = scan_cmd->add_flag(
        "--staged", staged, "Scan only lines added in the git index (what will be committed)");
    auto* hook_opt = scan_cmd->add_flag(
        "--hook", hook, "Pre-commit mode: --staged --strict, plus advice when blocking");
    scan_cmd->add_option("--baseline", baseline_file, "Ignore findings listed in this baseline");
    scan_cmd
        ->add_option("--baseline-write", baseline_write_file,
                     "Write all current findings to a baseline (hashes only) and exit 0")
        ->excludes(staged_opt)
        ->excludes(hook_opt);
    scan_cmd->add_option("--output", output_file,
                         "Write the report to this file (mode 0600) instead of stdout");
    auto* fail_on_opt =
        scan_cmd->add_option("--fail-on", fail_on, "Lowest severity that fails the scan")
            ->check(CLI::IsMember({"low", "medium", "high", "critical"}))
            ->default_val("medium");
    auto* min_confidence_opt = scan_cmd
                                   ->add_option("--min-confidence", min_confidence,
                                                "Lowest confidence (0-1) that fails the scan")
                                   ->check(CLI::Range(0.0, 1.0))
                                   ->default_val(0.5);
    auto* workers_opt = scan_cmd
                            ->add_option("-j,--workers,--jobs", workers,
                                         "Worker threads (0 = automatic, honoring OMP_NUM_THREADS)")
                            ->check(CLI::Range(0, 256))
                            ->default_val(0);
    scan_cmd->add_flag("--timing", timing, "Print per-stage wall-clock timing to stderr");
    scan_cmd->add_flag("--verbose", verbose, "Print effective settings and summary to stderr");
    scan_cmd->add_flag("--no-redact", no_redact, "Show raw secret values in output");
    scan_cmd->add_flag("--strict", strict, "Exit with code 2 on scan errors even with no findings");
    scan_cmd->add_flag("--no-entropy", no_entropy, "Disable entropy-based detection pass");

    auto* rules_cmd = app.add_subcommand("rules", "Work with detection rules");
    rules_cmd->require_subcommand(1);
    auto* lint_cmd = rules_cmd->add_subcommand("lint", "Check rules for mistakes");
    std::vector<std::string> lint_files;
    lint_cmd->add_option("files", lint_files, "TOML files to check (default: built-in rules)");

    auto* hook_cmd = app.add_subcommand("hook", "Manage the git pre-commit hook");
    hook_cmd->require_subcommand(1);
    auto* install_cmd = hook_cmd->add_subcommand("install", "Block commits that add secrets");
    auto* remove_cmd = hook_cmd->add_subcommand("remove", "Remove Sentinel from the hook");

    try {
        app.parse(argc, argv);
    } catch (const CLI::ParseError& e) {
        // --help and --version report code 0; every usage error maps to the documented code 2.
        return app.exit(e) == 0 ? kExitClean : kExitError;
    }

    if (*lint_cmd) return run_rules_lint(lint_files);
    if (*install_cmd) return run_hook_install();
    if (*remove_cmd) return run_hook_remove();
    if (hook) {
        staged = true;
        strict = true;
    }

    const double total_t0 = par_now();

    // Settings precedence: CLI flags, repository config, user config, built-in defaults.
    std::error_code ec;
    if (!std::filesystem::exists(target_path, ec)) {
        std::cerr << "error: path does not exist: " << target_path << "\n";
        return kExitError;
    }
    const std::filesystem::path target(target_path);
    const auto repo_root = sentinel::find_repo_root(target);
    const auto config_dir = repo_root.value_or(
        std::filesystem::is_directory(target, ec) ? target : target.parent_path());
    auto config_res = sentinel::load_effective_config(config_dir, config_file);
    if (!config_res) {
        std::cerr << "error: " << config_res.error().message << "\n";
        return kExitError;
    }
    sentinel::Config config = std::move(config_res.value());
    for (const auto& w : config.warnings) std::cerr << "warning: " << w << "\n";
    const sentinel::Settings& settings = config.settings;

    if (max_size_opt->count() == 0) max_size_mb = settings.max_file_size_mb.value_or(max_size_mb);
    if (workers_opt->count() == 0) workers = settings.workers.value_or(workers);

    sentinel::FailPolicy policy;
    policy.fail_on = sentinel::severity_from_string(fail_on).value_or(policy.fail_on);
    policy.min_confidence = min_confidence;
    if (fail_on_opt->count() == 0) policy.fail_on = settings.fail_on.value_or(policy.fail_on);
    if (min_confidence_opt->count() == 0) {
        policy.min_confidence = settings.min_confidence.value_or(policy.min_confidence);
    }

    sentinel::ScanOptions opt;
    opt.max_bytes = static_cast<std::uint64_t>(max_size_mb * 1024.0 * 1024.0);
    opt.extra_excludes = settings.exclude;
    opt.extra_excludes.insert(opt.extra_excludes.end(), excludes.begin(), excludes.end());
    opt.workers = workers;
    opt.strict = strict;
    opt.enable_entropy_pass = !no_entropy && settings.entropy.value_or(true);

    const int effective_workers = sentinel::resolve_workers(opt.workers);
    if (verbose) {
        std::cerr << "[sentinel] version=" << SENTINEL_VERSION
                  << " openmp=" << (par_enabled() ? "on" : "off")
                  << " requested_workers=" << opt.workers
                  << " effective_workers=" << effective_workers << "\n";
    }

    // Load the baseline up front so a bad one fails before the scan. --baseline-write records
    // everything found, so it ignores any existing baseline.
    std::optional<sentinel::Baseline> baseline;
    const std::filesystem::path baseline_path =
        baseline_file.empty() ? settings.baseline.value_or(std::filesystem::path())
                              : std::filesystem::path(baseline_file);
    if (!baseline_path.empty() && baseline_write_file.empty()) {
        auto res = sentinel::load_baseline(baseline_path);
        if (!res) {
            std::cerr << "error: " << res.error().message << "\n";
            return kExitError;
        }
        baseline = std::move(res.value());
    }

    // Compile the RuleSet once before scanning (immutable thereafter).
    auto ruleset_res =
        sentinel::RuleSet::compile(std::move(config.rules), std::move(config.allowlist));
    if (!ruleset_res) {
        std::cerr << "error: " << ruleset_res.error().message << "\n";
        return kExitError;
    }
    const sentinel::RuleSet rules = std::move(ruleset_res.value());

    // Stage A: Discover & filter.
    const double discover_t0 = par_now();
    if (staged && !repo_root) {
        std::cerr << "error: --staged needs a git repository\n";
        return kExitError;
    }
    auto disc_res =
        staged ? sentinel::discover_staged(*repo_root, opt) : sentinel::discover_files(target, opt);
    const double discover_s = par_now() - discover_t0;
    if (!disc_res) {
        std::cerr << "error: " << disc_res.error().message << "\n";
        return kExitError;
    }
    auto disc = std::move(disc_res.value());

    // Stage B & C: Parallel scan, then deterministic merge/sort.
    sentinel::ScanResult result = sentinel::scan_files(disc.tasks, rules, opt, g_stop_flag);
    result.timings.discover_s = discover_s;
    result.files_discovered = disc.files_discovered;
    result.files_skipped += disc.files_skipped;
    result.errors.insert(result.errors.begin(), disc.errors.begin(), disc.errors.end());
    sentinel::sort_errors(result.errors);

    for (const auto& note : disc.notes) std::cerr << "note: " << note << "\n";
    // Emit non-fatal scan warnings to stderr (never containing secrets).
    for (const auto& err : result.errors) {
        std::cerr << "warning: " << err.file << ": " << err.message << "\n";
    }

    if (!baseline_write_file.empty()) {
        if (result.interrupted) {
            std::cerr << "error: scan interrupted; baseline not written\n";
            return kExitInterrupted;
        }
        const auto res = sentinel::write_baseline(baseline_write_file, result.findings);
        if (!res) {
            std::cerr << "error: " << res.error().message << "\n";
            return kExitError;
        }
        std::cerr << "Wrote " << result.findings.size() << " finding(s) to " << baseline_write_file
                  << "\n";
        return kExitClean;
    }
    if (baseline) {
        // A partial scan would make entries for unscanned files look stale.
        const bool full_scan = !staged && !result.interrupted && opt.extra_excludes.empty() &&
                               std::filesystem::is_directory(target, ec) &&
                               (!repo_root || std::filesystem::equivalent(target, *repo_root, ec));
        if (full_scan) {
            const auto stale = sentinel::stale_entries(result.findings, *baseline);
            for (const auto& s : stale) {
                std::cerr << "note: baseline entry no longer found: " << s << "\n";
            }
            if (!stale.empty()) {
                std::cerr << "note: refresh the baseline with --baseline-write\n";
            }
        }
        result.baseline_suppressed = sentinel::apply_baseline(result.findings, *baseline);
    }

    // Stage D: Report.
    const double report_t0 = par_now();
    sentinel::ReportOptions rep_opt;
    rep_opt.redact = !no_redact && settings.redact.value_or(true);
    rep_opt.include_timings = timing;
    rep_opt.policy = policy;
    rep_opt.color =
        output_file.empty() && ::isatty(STDOUT_FILENO) == 1 && std::getenv("NO_COLOR") == nullptr;
    const std::string report = format == "json"    ? sentinel::format_json_report(result, rep_opt)
                               : format == "sarif" ? sentinel::format_sarif_report(result, rules)
                                                   : sentinel::format_text_report(result, rep_opt);
    if (output_file.empty()) {
        std::cout << report << std::flush;
    } else if (write_private_file(output_file, report)) {
        std::cerr << "warning: " << output_file
                  << " shows where secrets are; do not commit or share it\n";
    } else {
        std::cerr << "error: unable to write " << output_file << "\n";
        return kExitError;
    }
    result.timings.report_s = par_now() - report_t0;
    result.timings.total_s = par_now() - total_t0;

    if (timing) {
        const double mib = static_cast<double>(result.bytes_scanned) / (1024.0 * 1024.0);
        const double mib_per_s = result.timings.scan_s > 0.0 ? (mib / result.timings.scan_s) : 0.0;
        std::cerr << std::fixed << std::setprecision(4) << "timing:\n"
                  << "  discover:   " << result.timings.discover_s << " s"
                  << " (mode=" << (disc.used_git ? "git" : "fs") << ")\n"
                  << "  sort:       " << result.timings.sort_s << " s\n"
                  << "  scan:       " << result.timings.scan_s << " s"
                  << " (" << std::setprecision(2) << mib << " MiB, " << mib_per_s << " MiB/s)\n"
                  << std::setprecision(4) << "  merge_sort: " << result.timings.merge_sort_s
                  << " s\n"
                  << "  report:     " << result.timings.report_s << " s\n"
                  << "  busy:       max=" << result.timings.busy_max_s
                  << " s mean=" << result.timings.busy_mean_s
                  << " s threads=" << result.timings.threads << "\n"
                  << "  total:      " << result.timings.total_s << " s\n"
                  << "  files:      discovered=" << result.files_discovered
                  << " scanned=" << result.files_scanned << " skipped=" << result.files_skipped
                  << " errors=" << result.errors.size() << "\n";
    }

    if (result.interrupted) {
        return kExitInterrupted;
    }
    if (std::any_of(result.findings.begin(), result.findings.end(),
                    [&](const sentinel::Finding& f) { return policy.blocks(f); })) {
        if (hook) {
            std::cerr << "\nsentinel: commit blocked. Remove the secret(s) above, git add, and "
                         "commit again.\n"
                         "sentinel: false alarm? Add a sentinel:ignore comment, use an allowlist "
                         "or baseline, or bypass once "
                         "with SKIP=sentinel git commit\n";
        }
        return kExitFindings;
    }
    if (opt.strict && !result.errors.empty()) {
        if (hook) {
            std::cerr << "sentinel: commit blocked because some staged files could not be fully "
                         "scanned (see warnings above).\n";
        }
        return kExitError;
    }
    return kExitClean;
}
