#include "sentinel/report/text_reporter.hpp"

#include <iomanip>
#include <sstream>
#include <string_view>

#include "sentinel/core/io.hpp"
#include "sentinel/detector/scanner.hpp"

namespace sentinel {
namespace {

std::string_view severity_color(Severity s) {
    return s >= Severity::High ? "\033[31m" : "\033[33m";
}

}  // namespace

void write_text_report(std::ostream& out, const ScanResult& result, const ReportOptions& opt) {
    const std::string_view reset = opt.color ? "\033[0m" : "";
    std::size_t blocking = 0;
    for (const auto& f : result.findings) {
        const bool blocks = opt.policy.blocks(f);
        if (blocks) ++blocking;
        const std::string secret =
            opt.redact ? redact_secret(f.secret, opt.redact_visible_chars) : f.secret;
        const std::string_view color = !opt.color ? ""
                                       : blocks   ? severity_color(f.severity)
                                                  : "\033[2m";
        out << color << printable(f.file) << ":" << f.line << ":" << f.column << " ["
            << to_string(f.severity) << "] " << f.rule_id << reset
            << " secret=" << printable(secret) << std::fixed << std::setprecision(2)
            << " confidence=" << f.confidence << " entropy=" << f.entropy
            << " fingerprint=" << f.fingerprint.substr(0, 12) << (blocks ? "" : " (not blocking)")
            << "\n";
    }
    if (result.findings.empty()) {
        out << "No secrets found (" << result.files_scanned << " files scanned).\n";
    } else {
        out << "\nFound " << blocking << " secret(s)";
        if (blocking < result.findings.size()) {
            out << " and " << result.findings.size() - blocking << " unlikely match(es)";
        }
        out << " across " << result.files_scanned << " scanned file(s).\n";
    }
    if (result.baseline_suppressed > 0) {
        out << result.baseline_suppressed << " known finding(s) hidden by the baseline.\n";
    }
    if (result.inline_ignored > 0) {
        out << result.inline_ignored << " finding(s) hidden by sentinel:ignore comments.\n";
    }
}

std::string format_text_report(const ScanResult& result, const ReportOptions& opt) {
    std::ostringstream oss;
    write_text_report(oss, result, opt);
    return oss.str();
}

}  // namespace sentinel
