#include "sentinel/report/json_reporter.hpp"

#include <nlohmann/json.hpp>
#include <sstream>

#include "sentinel/detector/scanner.hpp"

namespace sentinel {

void write_json_report(std::ostream& out, const ScanResult& result, const ReportOptions& opt) {
    nlohmann::ordered_json doc;
    doc["schema_version"] = "1.0";
    doc["sentinel_version"] = SENTINEL_VERSION;
    doc["interrupted"] = result.interrupted;

    auto findings_json = nlohmann::ordered_json::array();
    for (const auto& f : result.findings) {
        nlohmann::ordered_json item;
        item["rule_id"] = f.rule_id;
        item["file"] = f.file;
        item["line"] = f.line;
        item["column"] = f.column;
        item["severity"] = to_string(f.severity);
        item["confidence"] = f.confidence;
        item["blocking"] = opt.policy.blocks(f);
        item["entropy"] = f.entropy;
        item["fingerprint"] = f.fingerprint;
        item["secret"] = opt.redact ? redact_secret(f.secret, opt.redact_visible_chars) : f.secret;
        findings_json.push_back(std::move(item));
    }
    doc["findings"] = std::move(findings_json);

    auto errors_json = nlohmann::ordered_json::array();
    for (const auto& e : result.errors) {
        nlohmann::ordered_json item;
        item["file"] = e.file;
        item["message"] = e.message;
        errors_json.push_back(std::move(item));
    }
    doc["errors"] = std::move(errors_json);

    doc["stats"] = {
        {"files_discovered", result.files_discovered},
        {"files_scanned", result.files_scanned},
        {"files_skipped", result.files_skipped},
        {"bytes_scanned", result.bytes_scanned},
        {"findings_count", result.findings.size()},
        {"errors_count", result.errors.size()},
        {"baseline_suppressed", result.baseline_suppressed},
        {"inline_ignored", result.inline_ignored},
    };

    if (opt.include_timings) {
        doc["timings"] = {
            {"discover_s", result.timings.discover_s},
            {"sort_s", result.timings.sort_s},
            {"scan_s", result.timings.scan_s},
            {"merge_sort_s", result.timings.merge_sort_s},
            {"busy_max_s", result.timings.busy_max_s},
            {"busy_mean_s", result.timings.busy_mean_s},
            {"threads", result.timings.threads},
        };
    }

    // File names and secrets may not be valid UTF-8; replace bad bytes instead of throwing.
    out << doc.dump(2, ' ', false, nlohmann::ordered_json::error_handler_t::replace) << "\n";
}

std::string format_json_report(const ScanResult& result, const ReportOptions& opt) {
    std::ostringstream oss;
    write_json_report(oss, result, opt);
    return oss.str();
}

}  // namespace sentinel
