#include "sentinel/core/baseline.hpp"

#include <algorithm>
#include <fstream>
#include <nlohmann/json.hpp>
#include <set>
#include <string_view>
#include <tuple>

#include "sentinel/core/io.hpp"

namespace sentinel {
namespace {

constexpr int kVersion = 1;
constexpr std::string_view kPrefix = "sha256:";

bool is_sha256_entry(std::string_view s) {
    return s.size() == kPrefix.size() + 64 && s.substr(0, kPrefix.size()) == kPrefix &&
           s.find_first_not_of("0123456789abcdef", kPrefix.size()) == std::string_view::npos;
}

}  // namespace

Result<Baseline> load_baseline(const std::filesystem::path& path) {
    const auto fail = [&](const std::string& why) {
        return Result<Baseline>::err("baseline " + path.string() + ": " + why);
    };
    const auto text = read_small_file(path);
    if (!text) return fail(text.error().message);

    const auto doc = nlohmann::json::parse(text.value(), nullptr, /*allow_exceptions=*/false);
    if (!doc.is_object()) return fail("not a valid JSON baseline");
    const auto version = doc.find("version");
    if (version == doc.end() || *version != kVersion) return fail("unsupported version");
    const auto results = doc.find("results");
    if (results == doc.end() || !results->is_array()) return fail("missing 'results' array");

    Baseline baseline;
    for (const auto& entry : *results) {
        const auto fp = entry.is_object() ? entry.find("fingerprint") : entry.end();
        if (!entry.is_object() || fp == entry.end() || !fp->is_string() ||
            !is_sha256_entry(fp->get_ref<const std::string&>())) {
            return fail("entry without a valid 'sha256:' fingerprint");
        }
        const auto field = [&](const char* key) {
            const auto it = entry.find(key);
            return it != entry.end() && it->is_string() ? it->get<std::string>() : std::string("?");
        };
        baseline.entries.insert_or_assign(fp->get_ref<const std::string&>().substr(kPrefix.size()),
                                          field("file") + " (" + field("rule_id") + ")");
    }
    return Result<Baseline>::ok(std::move(baseline));
}

Result<void> write_baseline(const std::filesystem::path& path,
                            const std::vector<Finding>& findings) {
    std::set<std::tuple<std::string, std::string, std::string>> entries;
    for (const auto& f : findings) entries.emplace(f.file, f.rule_id, f.fingerprint);

    nlohmann::ordered_json doc;
    doc["version"] = kVersion;
    doc["generated_by"] = std::string("sentinel ") + SENTINEL_VERSION;
    doc["results"] = nlohmann::ordered_json::array();
    for (const auto& [file, rule, fingerprint] : entries) {
        doc["results"].push_back({{"file", file},
                                  {"rule_id", rule},
                                  {"fingerprint", std::string(kPrefix) + fingerprint}});
    }

    const std::filesystem::path tmp = path.string() + ".tmp";
    std::error_code ec;
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        // Replace invalid UTF-8 (possible in file names) instead of throwing.
        out << doc.dump(2, ' ', false, nlohmann::ordered_json::error_handler_t::replace) << "\n";
        out.close();
        if (!out) {
            std::filesystem::remove(tmp, ec);
            return Result<void>::err("baseline " + path.string() + ": unable to write file");
        }
    }
    std::filesystem::rename(tmp, path, ec);
    if (ec) {
        const std::string why = ec.message();
        std::filesystem::remove(tmp, ec);
        return Result<void>::err("baseline " + path.string() + ": " + why);
    }
    return Result<void>::ok();
}

std::size_t apply_baseline(std::vector<Finding>& findings, const Baseline& baseline) {
    return std::erase_if(
        findings, [&](const Finding& f) { return baseline.entries.contains(f.fingerprint); });
}

std::vector<std::string> stale_entries(const std::vector<Finding>& findings,
                                       const Baseline& baseline) {
    std::set<std::string_view> present;
    for (const auto& f : findings) present.insert(f.fingerprint);
    std::vector<std::string> stale;
    for (const auto& [fingerprint, label] : baseline.entries) {
        if (!present.contains(fingerprint)) stale.push_back(label);
    }
    std::sort(stale.begin(), stale.end());
    return stale;
}

}  // namespace sentinel
