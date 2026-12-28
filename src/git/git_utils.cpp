#include "sentinel/git/git_utils.hpp"

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <map>
#include <optional>
#include <utility>

#include "sentinel/git/subprocess.hpp"

namespace sentinel {
namespace {

// Keep each git command line well below ARG_MAX.
constexpr std::size_t kMaxPathspecBytes = 256 * 1024;

struct StagedEntry {
    std::string old_blob;
    std::string new_blob;
    char status = '?';
    std::string old_path;  // set for renames only
    std::string path;
    std::string content;
};

Result<std::string> git(const std::filesystem::path& root, std::vector<std::string> args,
                        const std::string* stdin_data = nullptr) {
    const std::string command = args.front();
    auto res = run_git(std::move(args), root, stdin_data);
    if (!res) return Result<std::string>::err(res.error());
    if (res.value().exit_code != 0) {
        std::string why = std::move(res.value().stderr_data);
        while (!why.empty() && why.back() == '\n') why.pop_back();
        std::replace(why.begin(), why.end(), '\n', ' ');
        return Result<std::string>::err("git " + command + " failed: " + why);
    }
    return Result<std::string>::ok(std::move(res.value().stdout_data));
}

// Consume text up to `delim`; nullopt if there is none.
std::optional<std::string_view> take_until(std::string_view& in, char delim) {
    const auto pos = in.find(delim);
    if (pos == std::string_view::npos) return std::nullopt;
    const auto out = in.substr(0, pos);
    in.remove_prefix(pos + 1);
    return out;
}

template <typename T>
bool parse_number(std::string_view& in, T& out) {
    const auto [ptr, ec] = std::from_chars(in.data(), in.data() + in.size(), out);
    if (ec != std::errc()) return false;
    in.remove_prefix(static_cast<std::size_t>(ptr - in.data()));
    return true;
}

// "<start>[,<count>]"; the count defaults to 1.
bool parse_range(std::string_view& in, std::uint32_t& start, std::uint32_t& count) {
    if (!parse_number(in, start)) return false;
    count = 1;
    if (!in.empty() && in.front() == ',') {
        in.remove_prefix(1);
        return parse_number(in, count);
    }
    return true;
}

Result<std::vector<StagedEntry>> list_staged(const std::filesystem::path& root,
                                             DiscoveryResult& result) {
    using R = Result<std::vector<StagedEntry>>;
    // --raw also gives file modes and blob ids. T catches a symlink replaced by a regular file.
    auto raw = git(root, {"diff", "--cached", "--raw", "-z", "--no-abbrev", "--find-renames",
                          "--no-ext-diff", "--diff-filter=ACMRT"});
    if (!raw) return R::err(raw.error());

    std::vector<StagedEntry> entries;
    std::string_view in = raw.value();
    while (!in.empty()) {
        // ":<oldmode> <newmode> <oldblob> <newblob> <status>\0<path>\0[<newpath>\0]"
        const auto meta = take_until(in, '\0');
        const auto first = take_until(in, '\0');
        if (!meta || !first || meta->empty() || meta->front() != ':') {
            return R::err("unexpected output from git diff --raw");
        }
        std::string_view m = meta->substr(1);
        const auto old_mode = take_until(m, ' ');
        const auto new_mode = take_until(m, ' ');
        const auto old_blob = take_until(m, ' ');
        const auto new_blob = take_until(m, ' ');
        if (!old_mode || !new_mode || !old_blob || !new_blob || m.empty()) {
            return R::err("unexpected output from git diff --raw");
        }
        StagedEntry e;
        e.old_blob = *old_blob;
        e.new_blob = *new_blob;
        e.status = m.front();
        e.path = *first;
        if (e.status == 'R' || e.status == 'C') {
            const auto second = take_until(in, '\0');
            if (!second) return R::err("unexpected output from git diff --raw");
            e.old_path = std::exchange(e.path, std::string(*second));
        }
        ++result.files_discovered;
        // Only regular files (not submodules or symlinks) whose content changed.
        if (new_mode->substr(0, 3) != "100" || e.old_blob == e.new_blob) {
            ++result.files_skipped;
            continue;
        }
        entries.push_back(std::move(e));
    }
    return R::ok(std::move(entries));
}

Result<void> filter_by_size(const std::filesystem::path& root, const ScanOptions& opt,
                            std::vector<StagedEntry>& entries, DiscoveryResult& result) {
    std::string ids;
    for (const auto& e : entries) ids += e.new_blob + "\n";
    auto res = git(root, {"cat-file", "--batch-check=%(objectsize)"}, &ids);
    if (!res) return Result<void>::err(res.error());
    std::string_view in = res.value();
    std::vector<StagedEntry> kept;
    for (auto& e : entries) {
        auto line = take_until(in, '\n');
        std::uint64_t size = 0;
        if (!line || !parse_number(*line, size) || !line->empty()) {
            return Result<void>::err("unable to read staged version of " + e.path);
        }
        if (size > opt.max_bytes) {
            ++result.files_skipped;
            result.notes.push_back(e.path + ": larger than the size limit; not scanned");
            continue;
        }
        kept.push_back(std::move(e));
    }
    entries = std::move(kept);
    return Result<void>::ok();
}

Result<void> load_contents(const std::filesystem::path& root, std::vector<StagedEntry>& entries) {
    std::string ids;
    for (const auto& e : entries) ids += e.new_blob + "\n";
    auto res = git(root, {"cat-file", "--batch=%(objectsize)"}, &ids);
    if (!res) return Result<void>::err(res.error());
    std::string_view in = res.value();
    for (auto& e : entries) {
        auto line = take_until(in, '\n');
        std::size_t size = 0;
        if (!line || !parse_number(*line, size) || !line->empty() || in.size() < size + 1) {
            return Result<void>::err("unable to read staged version of " + e.path);
        }
        e.content = in.substr(0, size);
        in.remove_prefix(size + 1);
    }
    return Result<void>::ok();
}

using BlobPair = std::pair<std::string, std::string>;

Result<std::map<BlobPair, std::vector<LineRange>>> added_lines(
    const std::filesystem::path& root, const std::vector<StagedEntry>& entries) {
    using R = Result<std::map<BlobPair, std::vector<LineRange>>>;
    std::map<BlobPair, std::vector<LineRange>> out;
    std::size_t i = 0;
    while (i < entries.size()) {
        // Every option here pins behavior that user config or attributes could otherwise change.
        // --text matters most: a "-diff" attribute would hide a file's added lines.
        std::vector<std::string> args{"diff",
                                      "--cached",
                                      "-U0",
                                      "--inter-hunk-context=0",
                                      "--full-index",
                                      "--text",
                                      "--no-color",
                                      "--no-ext-diff",
                                      "--no-textconv",
                                      "--find-renames",
                                      "--diff-filter=MR",
                                      "--"};
        std::size_t bytes = 0;
        std::size_t paths = 0;
        for (; i < entries.size() && bytes < kMaxPathspecBytes; ++i) {
            const auto& e = entries[i];
            if (e.status != 'M' && e.status != 'R') continue;
            args.push_back(e.path);
            if (!e.old_path.empty()) args.push_back(e.old_path);
            bytes += e.path.size() + e.old_path.size() + 2;
            ++paths;
        }
        if (paths == 0) break;
        auto diff = git(root, std::move(args));
        if (!diff) return R::err(diff.error());
        auto sections = parse_unified_diff(diff.value());
        if (!sections) return R::err(sections.error());
        for (auto& s : sections.value()) {
            out.insert_or_assign({std::move(s.old_blob), std::move(s.new_blob)},
                                 std::move(s.added));
        }
    }
    return R::ok(std::move(out));
}

}  // namespace

Result<std::vector<DiffSection>> parse_unified_diff(std::string_view diff) {
    using R = Result<std::vector<DiffSection>>;
    std::vector<DiffSection> sections;
    std::uint32_t old_left = 0;
    std::uint32_t new_left = 0;
    std::uint32_t new_line = 0;

    while (!diff.empty()) {
        std::string_view line = diff;
        if (const auto taken = take_until(diff, '\n')) {
            line = *taken;
        } else {
            diff = {};
        }

        if (old_left > 0 || new_left > 0) {
            const char kind = line.empty() ? ' ' : line.front();
            if (kind == '\\') continue;  // "\ No newline at end of file"
            const bool in_old = kind == '-' || kind == ' ';
            const bool in_new = kind == '+' || kind == ' ';
            if ((!in_old && !in_new) || (in_old && old_left == 0) || (in_new && new_left == 0)) {
                return R::err("malformed diff hunk");
            }
            if (in_old) --old_left;
            if (in_new) {
                if (kind == '+') {
                    auto& added = sections.back().added;
                    if (!added.empty() && added.back().last + 1 == new_line) {
                        added.back().last = new_line;
                    } else {
                        added.push_back({new_line, new_line});
                    }
                }
                --new_left;
                ++new_line;
            }
            continue;
        }

        if (line.starts_with("diff --git ")) {
            sections.emplace_back();
        } else if (line.starts_with("index ") && !sections.empty()) {
            std::string_view ids = line.substr(6);
            const auto dots = ids.find("..");
            if (dots == std::string_view::npos) return R::err("malformed diff index line");
            sections.back().old_blob = ids.substr(0, dots);
            ids.remove_prefix(dots + 2);
            sections.back().new_blob = ids.substr(0, ids.find(' '));
        } else if (line.starts_with("@@ -")) {
            std::uint32_t old_start = 0;
            line.remove_prefix(4);
            if (sections.empty() || !parse_range(line, old_start, old_left) ||
                !line.starts_with(" +")) {
                return R::err("malformed diff hunk header");
            }
            line.remove_prefix(2);
            if (!parse_range(line, new_line, new_left) || !line.starts_with(" @@") ||
                new_left > UINT32_MAX - new_line || (new_line == 0 && new_left > 0)) {
                return R::err("malformed diff hunk header");
            }
        }
    }
    if (old_left > 0 || new_left > 0) return R::err("truncated diff");
    return R::ok(std::move(sections));
}

Result<DiscoveryResult> discover_staged(const std::filesystem::path& repo_root,
                                        const ScanOptions& opt) {
    using R = Result<DiscoveryResult>;
    DiscoveryResult result;
    result.used_git = true;

    auto listed = list_staged(repo_root, result);
    if (!listed) return R::err(listed.error());
    auto entries = std::move(listed.value());
    result.files_skipped += std::erase_if(entries, [&](const StagedEntry& e) {
        return is_path_excluded(e.path, opt) || has_binary_extension(e.path);
    });
    if (entries.empty()) return R::ok(std::move(result));

    if (auto res = filter_by_size(repo_root, opt, entries, result); !res) {
        return R::err(res.error());
    }
    if (auto res = load_contents(repo_root, entries); !res) return R::err(res.error());
    result.files_skipped +=
        std::erase_if(entries, [](const StagedEntry& e) { return buffer_looks_binary(e.content); });

    auto added = added_lines(repo_root, entries);
    if (!added) return R::err(added.error());

    for (auto& e : entries) {
        FileTask task;
        task.path = repo_root / e.path;
        task.display_path = e.path;
        task.size = e.content.size();
        task.content = std::move(e.content);
        // New files, and any file whose diff is unexpectedly absent, are scanned in full.
        const auto it = added.value().find({e.old_blob, e.new_blob});
        if ((e.status == 'M' || e.status == 'R') && it != added.value().end()) {
            task.only_lines = it->second;
        }
        result.tasks.push_back(std::move(task));
    }
    return R::ok(std::move(result));
}

}  // namespace sentinel
