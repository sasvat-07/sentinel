// Scanning arbitrary bytes: no crash, findings point at real text, and results are repeatable.
#include <cstdint>
#include <cstdlib>
#include <string_view>

#include "sentinel/core/config.hpp"
#include "sentinel/core/ruleset.hpp"
#include "sentinel/detector/scanner.hpp"

using namespace sentinel;

namespace {

const RuleSet& builtin_rules() {
    static const RuleSet rules = [] {
        auto cfg = parse_config(embedded_default_config(), "built-in");
        auto set = RuleSet::compile(std::move(cfg.value().rules), std::move(cfg.value().allowlist));
        return std::move(set).value();
    }();
    return rules;
}

void require(bool ok) {
    if (!ok) std::abort();
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0) return 0;
    ScanOptions opt;
    // Small windows reach the long-line code with small inputs.
    if (data[0] & 1U) {
        opt.max_line = 128;
        opt.window_overlap = 32;
    }
    const char* path = (data[0] & 2U) ? "src/a.py" : "tests/a.env";
    const std::string_view text(reinterpret_cast<const char*>(data) + 1, size - 1);

    static ScanScratch scratch = builtin_rules().make_scratch();
    const auto found = scan_buffer(path, text, builtin_rules(), opt, scratch);
    for (const auto& f : found) {
        require(f.line >= 1 && f.column >= 1);
        require(f.confidence >= 0.0 && f.confidence <= 1.0);
        require(f.fingerprint.size() == 64);
        require(text.find(f.secret) != std::string_view::npos);
    }
    // Reusing scratch must not change anything.
    const auto again = scan_buffer(path, text, builtin_rules(), opt);
    require(found.size() == again.size());
    for (std::size_t i = 0; i < found.size(); ++i) {
        require(found[i].fingerprint == again[i].fingerprint && found[i].line == again[i].line &&
                found[i].column == again[i].column);
    }
    return 0;
}
