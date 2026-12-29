#pragma once

#include <ostream>
#include <string>

#include "sentinel/core/finding.hpp"

namespace sentinel {

struct ReportOptions {
    bool redact = true;
    std::size_t redact_visible_chars = 4;
    // JSON only. Off by default so identical scans produce byte-identical reports.
    bool include_timings = false;
    bool color = false;    // text only
    bool details = false;  // text only: add entropy and fingerprint columns
    FailPolicy policy;
};

std::string format_text_report(const ScanResult& result, const ReportOptions& opt = {});
void write_text_report(std::ostream& out, const ScanResult& result, const ReportOptions& opt = {});

}  // namespace sentinel
