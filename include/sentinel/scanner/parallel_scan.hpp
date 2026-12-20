#pragma once

#include <vector>

#include "sentinel/core/finding.hpp"
#include "sentinel/core/ruleset.hpp"

namespace sentinel {

// Resolve effective worker count from CLI option, OMP_NUM_THREADS, and cap.
int resolve_workers(int requested_workers, int max_auto_cap = 16);

// Scan a pre-collected list of files (Stage B + Stage C merge/sort).
// Phase 1 executes serially with the exact signature and loop shape that Phase 2
// parallelizes with OpenMP without changing any callee.
ScanResult scan_files(std::vector<FileTask>& files, const RuleSet& rules, const ScanOptions& opt,
                      const StopFlag& stop);

}  // namespace sentinel
