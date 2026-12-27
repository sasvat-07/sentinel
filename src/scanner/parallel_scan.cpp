#include "sentinel/scanner/parallel_scan.hpp"

#include <algorithm>
#include <cstdlib>
#include <exception>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "sentinel/core/parallel.hpp"
#include "sentinel/detector/scanner.hpp"
#include "sentinel/scanner/file_scanner.hpp"

namespace sentinel {

namespace {

constexpr int kMaxWorkers = 256;

bool omp_num_threads_is_set() {
    const char* env = std::getenv("OMP_NUM_THREADS");
    return env != nullptr && *env >= '1' && *env <= '9';
}

bool contains_line(const std::vector<LineRange>& ranges, std::uint32_t line) {
    const auto it =
        std::lower_bound(ranges.begin(), ranges.end(), line,
                         [](const LineRange& r, std::uint32_t l) { return r.last < l; });
    return it != ranges.end() && it->first <= line;
}

}  // namespace

int resolve_workers(int requested_workers, int max_auto_cap) {
    if (requested_workers > 0) {
        return std::min(requested_workers, kMaxWorkers);
    }
    // An explicit OMP_NUM_THREADS is honored; only the hardware default is capped, because libgomp
    // does not see cgroup CPU quotas and could oversubscribe a container.
    const int cap = omp_num_threads_is_set() ? kMaxWorkers : max_auto_cap;
    return std::clamp(par_max_threads(), 1, cap);
}

ScanResult scan_files(std::vector<FileTask>& files, const RuleSet& rules, const ScanOptions& opt,
                      const StopFlag& stop) {
    ScanResult out;

    const double sort_t0 = par_now();
    std::sort(files.begin(), files.end(),
              [](const FileTask& a, const FileTask& b) { return a.size > b.size; });
    out.timings.sort_s = par_now() - sort_t0;

    const double scan_t0 = par_now();
    const long n = static_cast<long>(files.size());
    const bool parallel = par_enabled() && n > opt.parallel_min_files;
    const int nthreads =
        parallel ? static_cast<int>(std::min<long>(resolve_workers(opt.workers), n)) : 1;

    // Regex match state is mutable, so every thread gets its own, prepared before the region.
    PerThread<ScanScratch> scratches;
    scratches.resize(static_cast<std::size_t>(nthreads));
    for (std::size_t t = 0; t < scratches.size(); ++t) scratches.at(t) = rules.make_scratch();

    std::uint64_t bytes = 0;
    std::uint64_t scanned = 0;
    std::uint64_t skipped = 0;
    std::uint64_t ignored = 0;
    bool interrupted = false;
    double busy_max = 0.0;
    double busy_sum = 0.0;

    par_set_dynamic(0);
    par_set_max_active_levels(1);

#ifdef _OPENMP
#pragma omp parallel num_threads(nthreads) if (parallel)                                \
    reduction(+ : bytes, scanned, skipped, ignored, busy_sum) reduction(max : busy_max) \
    reduction(|| : interrupted)
#endif
    {
        const double busy_t0 = par_now();
        ScanScratch& scratch = scratches.at(static_cast<std::size_t>(par_thread_id()));
        std::string buf;
        std::vector<Finding> local;
        std::vector<ScanError> local_err;

#ifdef _OPENMP
#pragma omp for schedule(dynamic, 1) nowait
#endif
        for (long i = 0; i < n; ++i) {
            if (stop.requested()) {
                interrupted = true;
                continue;
            }
            const FileTask& task = files[static_cast<std::size_t>(i)];
            try {
                if (!task.content) {
                    auto read_res = read_file_into(task.path, opt.max_bytes, buf);
                    if (!read_res) {
                        local_err.push_back({task.display_path, read_res.error().message});
                        continue;
                    }
                    if (!read_res.value()) {
                        ++skipped;
                        continue;
                    }
                }
                const std::string_view content = task.content ? *task.content : buf;
                auto f = scan_buffer(task.display_path, content, rules, opt, scratch);
                if (task.only_lines) {
                    std::erase_if(f, [&](const Finding& x) {
                        return !contains_line(*task.only_lines, x.line);
                    });
                }
                local.insert(local.end(), std::make_move_iterator(f.begin()),
                             std::make_move_iterator(f.end()));
                for (const std::size_t r : scratch.aborted_rules) {
                    local_err.push_back(
                        {task.display_path,
                         "rule '" + rules.rules()[r].rule.id +
                             "' hit a regex resource limit; results may be incomplete"});
                }
                ignored += scratch.inline_ignored;
                bytes += static_cast<std::uint64_t>(content.size());
                ++scanned;
            } catch (const std::exception& e) {
                local_err.push_back({task.display_path, e.what()});
            } catch (...) {
                local_err.push_back({task.display_path, "unknown error"});
            }
        }

        const double busy = par_now() - busy_t0;
        busy_max = busy;
        busy_sum += busy;

        // One short merge per thread, not per file.
#ifdef _OPENMP
#pragma omp critical(sentinel_merge)
#endif
        {
            out.findings.insert(out.findings.end(), std::make_move_iterator(local.begin()),
                                std::make_move_iterator(local.end()));
            out.errors.insert(out.errors.end(), std::make_move_iterator(local_err.begin()),
                              std::make_move_iterator(local_err.end()));
        }
    }

    out.timings.scan_s = par_now() - scan_t0;
    out.timings.busy_max_s = busy_max;
    out.timings.busy_mean_s = busy_sum / nthreads;
    out.timings.threads = nthreads;

    // Threads finish in arbitrary order; sorting makes the output reproducible.
    const double merge_t0 = par_now();
    sort_findings(out.findings);
    sort_errors(out.errors);
    out.timings.merge_sort_s = par_now() - merge_t0;

    out.bytes_scanned = bytes;
    out.files_scanned = scanned;
    out.files_skipped = skipped;
    out.inline_ignored = ignored;
    out.interrupted = interrupted;
    return out;
}

}  // namespace sentinel
