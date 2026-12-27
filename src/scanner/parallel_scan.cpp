#include "sentinel/scanner/parallel_scan.hpp"

#include <algorithm>
#include <exception>
#include <string>
#include <utility>
#include <vector>

#include "sentinel/core/parallel.hpp"
#include "sentinel/detector/scanner.hpp"
#include "sentinel/scanner/file_scanner.hpp"

namespace sentinel {

int resolve_workers(int requested_workers, int max_auto_cap) {
    if (requested_workers > 0) {
        return requested_workers;
    }
    const int auto_threads = par_max_threads();
    return std::clamp(auto_threads, 1, max_auto_cap);
}

ScanResult scan_files(std::vector<FileTask>& files, const RuleSet& rules, const ScanOptions& opt,
                      const StopFlag& stop) {
    ScanResult out;

    const double sort_t0 = par_now();
    std::sort(files.begin(), files.end(),
              [](const FileTask& a, const FileTask& b) { return a.size > b.size; });
    out.timings.sort_s = par_now() - sort_t0;

    // Phase 1: Stage B runs serially over the size-sorted list with reusable buffer and scratch.
    // Phase 2 converts this exact loop into `#pragma omp parallel ... #pragma omp for`.
    const double scan_t0 = par_now();
    std::string buf;
    ScanScratch scratch = rules.make_scratch();
    std::vector<Finding> local;
    std::vector<ScanError> local_err;
    std::uint64_t bytes = 0;
    std::uint64_t scanned = 0;
    std::uint64_t skipped = 0;

    const std::size_t n = files.size();
    for (std::size_t i = 0; i < n; ++i) {
        if (stop.requested()) {
            out.interrupted = true;
            continue;
        }
        try {
            auto read_res = read_file_into(files[i].path, opt.max_bytes, buf);
            if (!read_res) {
                local_err.push_back({files[i].display_path, read_res.error().message});
                continue;
            }
            if (!read_res.value()) {
                ++skipped;
                continue;
            }
            auto f = scan_buffer(files[i].display_path, buf, rules, opt, scratch);
            local.insert(local.end(), std::make_move_iterator(f.begin()),
                         std::make_move_iterator(f.end()));
            for (const std::size_t r : scratch.aborted_rules) {
                local_err.push_back(
                    {files[i].display_path,
                     "rule '" + rules.rules()[r].rule.id +
                         "' hit a regex resource limit; results may be incomplete"});
            }
            bytes += static_cast<std::uint64_t>(buf.size());
            ++scanned;
        } catch (const std::exception& e) {
            local_err.push_back({files[i].display_path, e.what()});
        } catch (...) {
            local_err.push_back({files[i].display_path, "unknown error"});
        }
    }

    const double scan_t1 = par_now();
    out.timings.scan_s = scan_t1 - scan_t0;
    out.timings.busy_max_s = out.timings.scan_s;

    // Stage C: merge and deterministic sort.
    const double merge_t0 = par_now();
    out.findings = std::move(local);
    out.errors = std::move(local_err);
    sort_findings(out.findings);
    sort_errors(out.errors);
    out.timings.merge_sort_s = par_now() - merge_t0;

    out.bytes_scanned = bytes;
    out.files_scanned = scanned;
    out.files_skipped = skipped;
    return out;
}

}  // namespace sentinel
