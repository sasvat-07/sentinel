#include "sentinel/report/text_reporter.hpp"

#include <iomanip>
#include <sstream>

#include "sentinel/detector/scanner.hpp"

namespace sentinel {

void write_text_report(std::ostream& out, const ScanResult& result, const ReportOptions& opt) {
    if (result.findings.empty()) {
        out << "No secrets found (" << result.files_scanned << " files scanned";
        if (result.baseline_suppressed > 0) {
            out << ", " << result.baseline_suppressed << " known finding(s) in baseline";
        }
        out << ").\n";
        return;
    }

    for (const auto& f : result.findings) {
        const std::string display_secret =
            opt.redact ? redact_secret(f.secret, opt.redact_visible_chars) : f.secret;
        out << f.file << ":" << f.line << ":" << f.column << " [" << to_string(f.severity) << "] "
            << f.rule_id << " secret=" << display_secret << " entropy=" << std::fixed
            << std::setprecision(2) << f.entropy << " fingerprint=" << f.fingerprint.substr(0, 12)
            << "\n";
    }
    out << "\nFound " << result.findings.size() << " secret(s) across " << result.files_scanned
        << " scanned file(s).\n";
    if (result.baseline_suppressed > 0) {
        out << result.baseline_suppressed << " known finding(s) hidden by the baseline.\n";
    }
}

std::string format_text_report(const ScanResult& result, const ReportOptions& opt) {
    std::ostringstream oss;
    write_text_report(oss, result, opt);
    return oss.str();
}

}  // namespace sentinel
