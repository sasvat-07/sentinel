#pragma once

#include <vector>

#include "sentinel/core/finding.hpp"
#include "sentinel/core/ruleset.hpp"

namespace sentinel {

// Resolve the worker count: explicit request, then OMP_NUM_THREADS, then the hardware default
// capped at max_auto_cap.
int resolve_workers(int requested_workers, int max_auto_cap = 16);

// Scan a pre-collected list of files (Stage B + Stage C merge/sort).
// Runs in parallel with OpenMP when there are more than opt.parallel_min_files files. The result
// does not depend on the thread count.
ScanResult scan_files(std::vector<FileTask>& files, const RuleSet& rules, const ScanOptions& opt,
                      const StopFlag& stop);

}  // namespace sentinel
