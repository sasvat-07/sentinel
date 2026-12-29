#include "sentinel/report/text_reporter.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <iomanip>
#include <sstream>
#include <string_view>
#include <vector>

#include "sentinel/core/io.hpp"
#include "sentinel/detector/scanner.hpp"

namespace sentinel {
namespace {

constexpr std::string_view kReset = "\033[0m";
constexpr std::string_view kBold = "\033[1m";
constexpr std::string_view kDim = "\033[2m";
// Longer cells, such as a whole secret with --no-redact, do not widen the column for every row.
constexpr std::size_t kMaxPadding = 40;

using Row = std::vector<std::string>;

std::string_view severity_color(Severity s) {
    return s >= Severity::High ? "\033[31m" : "\033[33m";
}

std::string count(std::size_t n, const std::string& one, const std::string& many) {
    return std::to_string(n) + " " + (n == 1 ? one : many);
}

std::string two_decimals(double value) {
    std::ostringstream out;
    out << std::fixed << std::setprecision(2) << value;
    return out.str();
}

// Terminal columns, counting each UTF-8 character as one.
std::size_t width(std::string_view text) {
    return static_cast<std::size_t>(std::count_if(text.begin(), text.end(), [](char c) {
        return (static_cast<unsigned char>(c) & 0xC0U) != 0x80U;
    }));
}

Row header(const ReportOptions& opt) {
    Row row{"SEVERITY", "CONFIDENCE", "RULE", "SECRET"};
    if (opt.details) row.insert(row.end(), {"ENTROPY", "FINGERPRINT"});
    row.emplace_back("LOCATION");
    return row;
}

Row cells(const Finding& f, const ReportOptions& opt) {
    const std::string secret =
        opt.redact ? redact_secret(f.secret, opt.redact_visible_chars) : f.secret;
    Row row{std::string(to_string(f.severity)), two_decimals(f.confidence), printable(f.rule_id),
            printable(secret)};
    if (opt.details) {
        row.push_back(two_decimals(f.entropy));
        row.push_back(f.fingerprint.substr(0, 12));
    }
    // Last, so that long paths need no padding.
    row.push_back(printable(f.file) + ":" + std::to_string(f.line) + ":" +
                  std::to_string(f.column));
    return row;
}

void write_section(std::ostream& out, std::string_view title, std::vector<const Finding*> findings,
                   bool blocking, const ReportOptions& opt) {
    if (findings.empty()) return;
    // Worst first; findings of equal severity stay in file order.
    std::stable_sort(findings.begin(), findings.end(),
                     [](const Finding* a, const Finding* b) { return a->severity > b->severity; });

    std::vector<Row> rows{header(opt)};
    for (const Finding* f : findings) rows.push_back(cells(*f, opt));
    std::vector<std::size_t> widths(rows.front().size(), 0);
    for (const Row& row : rows) {
        for (std::size_t c = 0; c < row.size(); ++c) {
            widths[c] = std::max(widths[c], std::min(width(row[c]), kMaxPadding));
        }
    }

    const auto paint = [&](std::string_view color) { return opt.color ? color : ""; };
    out << paint(kBold) << title << " (" << findings.size() << ")" << paint(kReset) << "\n\n";
    for (std::size_t r = 0; r < rows.size(); ++r) {
        const Row& row = rows[r];
        out << "  "
            << paint(r == 0 || !blocking ? kDim : severity_color(findings[r - 1]->severity));
        for (std::size_t c = 0; c < row.size(); ++c) {
            out << row[c];
            // Only the severity of a blocking finding is colored, the rest of its row is not.
            if (c == 0 && r > 0 && blocking) out << paint(kReset);
            if (c + 1 == row.size()) break;
            const std::size_t used = width(row[c]);
            out << std::string(widths[c] > used ? widths[c] - used + 2 : 2, ' ');
        }
        out << (r > 0 && blocking ? "" : paint(kReset)) << "\n";
    }
    out << "\n";
}

// ": 5 critical, 1 high"
std::string by_severity(const std::vector<const Finding*>& findings) {
    std::string out;
    for (const Severity s :
         std::array{Severity::Critical, Severity::High, Severity::Medium, Severity::Low}) {
        const auto n = std::count_if(findings.begin(), findings.end(),
                                     [&](const Finding* f) { return f->severity == s; });
        if (n == 0) continue;
        out += (out.empty() ? ": " : ", ") + std::to_string(n) + " " + std::string(to_string(s));
    }
    return out;
}

}  // namespace

void write_text_report(std::ostream& out, const ScanResult& result, const ReportOptions& opt) {
    std::vector<const Finding*> blocking;
    std::vector<const Finding*> unlikely;
    for (const auto& f : result.findings)
        (opt.policy.blocks(f) ? blocking : unlikely).push_back(&f);

    write_section(out, "SECRETS", blocking, true, opt);
    write_section(out, "NOT BLOCKING", unlikely, false, opt);

    const std::string files = count(result.files_scanned, "file", "files") + " scanned";
    if (blocking.empty()) {
        out << "No secrets found";
    } else {
        out << "Found " << count(blocking.size(), "secret", "secrets") << by_severity(blocking);
    }
    out << " (" << files << ").\n";
    if (!unlikely.empty()) {
        out << count(unlikely.size(), "weaker match does", "weaker matches do")
            << " not block: low confidence or severity.\n";
    }
    if (result.baseline_suppressed > 0) {
        out << count(result.baseline_suppressed, "known finding", "known findings")
            << " hidden by the baseline.\n";
    }
    if (result.inline_ignored > 0) {
        out << count(result.inline_ignored, "finding", "findings")
            << " hidden by sentinel:ignore comments.\n";
    }
}

std::string format_text_report(const ScanResult& result, const ReportOptions& opt) {
    std::ostringstream oss;
    write_text_report(oss, result, opt);
    return oss.str();
}

}  // namespace sentinel
