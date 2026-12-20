#pragma once

#include <ostream>
#include <string>

#include "sentinel/core/finding.hpp"

namespace sentinel {

struct ReportOptions {
    bool redact = true;
    std::size_t redact_visible_chars = 4;
};

std::string format_text_report(const ScanResult& result, const ReportOptions& opt = {});
void write_text_report(std::ostream& out, const ScanResult& result, const ReportOptions& opt = {});

}  // namespace sentinel
