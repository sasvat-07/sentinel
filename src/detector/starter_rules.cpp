#include "sentinel/detector/starter_rules.hpp"

#include <stdexcept>

#include "sentinel/core/config.hpp"

namespace sentinel {
namespace {

Config embedded() {
    auto cfg = parse_config(embedded_default_config(), "built-in rules");
    if (!cfg) throw std::logic_error(cfg.error().message);
    return std::move(cfg.value());
}

}  // namespace

std::vector<Rule> starter_rules() {
    return embedded().rules;
}

Allowlist default_allowlist() {
    return embedded().allowlist;
}

}  // namespace sentinel
