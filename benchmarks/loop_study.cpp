// Measures alternatives to the production scan loop without adding switches to Sentinel itself:
// the OpenMP schedule (set OMP_SCHEDULE), the file order, and read() versus mmap().
//
//   OMP_SCHEDULE=dynamic,1 OMP_NUM_THREADS=8 loop_study DIR sorted|unsorted read|mmap
//
// Prints one line of JSON.
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <string>
#include <string_view>
#include <vector>

#include "sentinel/core/config.hpp"
#include "sentinel/core/parallel.hpp"
#include "sentinel/core/ruleset.hpp"
#include "sentinel/detector/scanner.hpp"
#include "sentinel/scanner/file_discovery.hpp"
#include "sentinel/scanner/file_scanner.hpp"

using namespace sentinel;

namespace {

std::size_t scan_mapped(const FileTask& task, const RuleSet& rules, const ScanOptions& opt,
                        ScanScratch& scratch) {
    const int fd = ::open(task.path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    struct stat st{};
    std::size_t found = 0;
    if (::fstat(fd, &st) == 0 && st.st_size > 0) {
        const auto size = static_cast<std::size_t>(st.st_size);
        void* map = ::mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (map != MAP_FAILED) {
            const std::string_view text(static_cast<const char*>(map), size);
            if (!buffer_looks_binary(text)) {
                found = scan_buffer(task.display_path, text, rules, opt, scratch).size();
            }
            ::munmap(map, size);
        }
    }
    ::close(fd);
    return found;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 4) {
        std::fprintf(stderr, "usage: loop_study DIR sorted|unsorted read|mmap\n");
        return 2;
    }
    const bool sorted = std::string_view(argv[2]) == "sorted";
    const bool use_mmap = std::string_view(argv[3]) == "mmap";

    auto cfg = parse_config(embedded_default_config(), "built-in").value();
    const RuleSet rules = RuleSet::compile(std::move(cfg.rules), std::move(cfg.allowlist)).value();
    const ScanOptions opt;
    auto files = discover_files(argv[1], opt).value().tasks;
    if (sorted) {
        std::sort(files.begin(), files.end(),
                  [](const FileTask& a, const FileTask& b) { return a.size > b.size; });
    }

    const long n = static_cast<long>(files.size());
    double busy_max = 0;
    double busy_sum = 0;
    double longest_file = 0;
    std::size_t findings = 0;
    const int threads = par_max_threads();
    const double t0 = par_now();
#ifdef _OPENMP
#pragma omp parallel reduction(max : busy_max, longest_file) reduction(+ : busy_sum, findings)
#endif
    {
        ScanScratch scratch = rules.make_scratch();
        std::string buf;
        const double start = par_now();
#ifdef _OPENMP
#pragma omp for schedule(runtime) nowait
#endif
        for (long i = 0; i < n; ++i) {
            const FileTask& task = files[static_cast<std::size_t>(i)];
            const double file_start = par_now();
            if (use_mmap) {
                findings += scan_mapped(task, rules, opt, scratch);
            } else {
                const auto res = read_file_into(task.path, opt.max_bytes, buf);
                if (res && res.value()) {
                    findings += scan_buffer(task.display_path, buf, rules, opt, scratch).size();
                }
            }
            longest_file = std::max(longest_file, par_now() - file_start);
        }
        busy_max = par_now() - start;
        busy_sum += par_now() - start;
    }
    std::printf(
        "{\"scan_s\": %.6f, \"imbalance\": %.4f, \"longest_file_s\": %.6f, \"findings\": %zu, "
        "\"threads\": %d}\n",
        par_now() - t0, busy_max * threads / busy_sum, longest_file, findings, threads);
    return 0;
}
