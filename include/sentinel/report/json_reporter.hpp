#pragma once

#include <ostream>
#include <string>

#include "sentinel/core/finding.hpp"
#include "sentinel/report/text_reporter.hpp"

namespace sentinel {

std::string format_json_report(const ScanResult& result, const ReportOptions& opt = {});
void write_json_report(std::ostream& out, const ScanResult& result, const ReportOptions& opt = {});

}  // namespace sentinel
