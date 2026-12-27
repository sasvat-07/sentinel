#include "sentinel/report/sarif_reporter.hpp"

#include <map>
#include <nlohmann/json.hpp>
#include <string_view>

namespace sentinel {
namespace {

using Json = nlohmann::ordered_json;

std::string_view level(Severity s) {
    switch (s) {
        case Severity::Low:
            return "note";
        case Severity::Medium:
            return "warning";
        default:
            return "error";
    }
}

// Relative URI reference: percent-encode everything outside RFC 3986 "unreserved" and '/'.
std::string encode_uri(std::string_view path) {
    static constexpr std::string_view kSafe =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/";
    static constexpr std::string_view kHex = "0123456789ABCDEF";
    std::string out;
    for (const char c : path) {
        if (kSafe.find(c) != std::string_view::npos) {
            out += c;
        } else {
            const auto b = static_cast<unsigned char>(c);
            out += '%';
            out += kHex[b >> 4U];
            out += kHex[b & 0x0FU];
        }
    }
    return out;
}

}  // namespace

std::string format_sarif_report(const ScanResult& result, const RuleSet& rules) {
    std::map<std::string, std::string> descriptions = {
        {"generic-high-entropy-base64", "High-entropy base64-like string"},
        {"generic-high-entropy-hex", "High-entropy hexadecimal string"},
    };
    for (const auto& r : rules.rules()) {
        descriptions[r.rule.id] = r.rule.description.empty() ? r.rule.id : r.rule.description;
    }

    Json rule_list = Json::array();
    std::map<std::string, std::size_t> index;
    Json results = Json::array();
    for (const auto& f : result.findings) {
        const auto& description = descriptions[f.rule_id];
        const auto [it, inserted] = index.emplace(f.rule_id, index.size());
        if (inserted) {
            rule_list.push_back({{"id", f.rule_id},
                                 {"shortDescription", {{"text", description}}},
                                 {"defaultConfiguration", {{"level", level(f.severity)}}}});
        }
        results.push_back(
            {{"ruleId", f.rule_id},
             {"ruleIndex", it->second},
             {"level", level(f.severity)},
             {"message", {{"text", "Possible hardcoded secret: " + description}}},
             {"locations",
              Json::array(
                  {{{"physicalLocation",
                     {{"artifactLocation", {{"uri", encode_uri(f.file)}, {"uriBaseId", "SRCROOT"}}},
                      {"region", {{"startLine", f.line}}}}}}})},
             {"partialFingerprints", {{"sentinelFingerprint/v1", f.fingerprint}}},
             {"properties", {{"severity", to_string(f.severity)}, {"confidence", f.confidence}}}});
    }

    Json doc;
    doc["$schema"] = "https://json.schemastore.org/sarif-2.1.0.json";
    doc["version"] = "2.1.0";
    doc["runs"] = Json::array(
        {{{"tool",
           {{"driver",
             {{"name", "Sentinel"}, {"version", SENTINEL_VERSION}, {"rules", rule_list}}}}},
          {"invocations", Json::array({{{"executionSuccessful", !result.interrupted}}})},
          {"results", results}}});
    return doc.dump(2, ' ', false, Json::error_handler_t::replace) + "\n";
}

}  // namespace sentinel
