#include "sentinel/scanner/file_discovery.hpp"

#include <sys/stat.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

#include "sentinel/git/subprocess.hpp"

namespace sentinel {
namespace {

constexpr std::size_t kBinaryProbeBytes = 8192;

std::string to_lower_copy(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

bool is_builtin_excluded_dir(std::string_view name) {
    static constexpr std::array<std::string_view, 7> kExcludedDirs = {
        ".git", "node_modules", "dist", "vendor", "build", "__pycache__", ".cache",
    };
    for (const auto d : kExcludedDirs) {
        if (name == d) return true;
    }
    return false;
}

std::string normalize_display_path(const std::filesystem::path& root,
                                   const std::filesystem::path& full) {
    // Every path is built by appending to `root`, so no file system access is needed.
    std::string_view rel = full.native();
    const std::string_view base = root.native();
    if (!rel.starts_with(base)) return full.generic_string();
    rel.remove_prefix(base.size());
    while (rel.starts_with('/')) rel.remove_prefix(1);
    return rel.empty() ? "." : std::string(rel);
}

// Minimal glob matcher supporting '*', '?', and literal characters.
bool glob_match(std::string_view pattern, std::string_view text) {
    std::size_t p = 0;
    std::size_t t = 0;
    std::size_t star = std::string_view::npos;
    std::size_t match = 0;
    while (t < text.size()) {
        if (p < pattern.size() && (pattern[p] == '?' || pattern[p] == text[t])) {
            ++p;
            ++t;
        } else if (p < pattern.size() && pattern[p] == '*') {
            star = p++;
            match = t;
        } else if (star != std::string_view::npos) {
            p = star + 1;
            t = ++match;
        } else {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == '*') ++p;
    return p == pattern.size();
}

struct IgnoreRule {
    std::filesystem::path base_dir;  // directory containing the .sentinelignore file
    std::string pattern;
    bool dir_only = false;
    bool anchored = false;
    bool negated = false;
};

void load_ignore_file(const std::filesystem::path& dir, std::vector<IgnoreRule>& rules) {
    const auto ignore_path = dir / ".sentinelignore";
    std::ifstream in(ignore_path);
    if (!in.is_open()) return;

    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        // Trim leading whitespace
        const auto start = line.find_first_not_of(" \t");
        if (start == std::string::npos) continue;
        std::string_view sv = std::string_view(line).substr(start);
        if (sv.front() == '#') continue;

        IgnoreRule r;
        r.base_dir = dir;
        if (sv.front() == '!') {
            r.negated = true;
            sv.remove_prefix(1);
        }
        if (!sv.empty() && sv.back() == '/') {
            r.dir_only = true;
            sv.remove_suffix(1);
        }
        if (!sv.empty() && sv.front() == '/') {
            r.anchored = true;
            sv.remove_prefix(1);
        }
        if (sv.empty()) continue;
        if (sv.find('/') != std::string_view::npos) {
            r.anchored = true;
        }
        r.pattern = std::string(sv);
        rules.push_back(std::move(r));
    }
}

bool is_ignored_by_rules(const std::vector<IgnoreRule>& rules, const std::filesystem::path& path,
                         bool is_dir) {
    bool ignored = false;
    for (const auto& r : rules) {
        if (r.dir_only && !is_dir) continue;
        // Rules only apply below the directory of their file, and the walk drops them on leaving it.
        const std::string rel_str = normalize_display_path(r.base_dir, path);

        bool matched = false;
        if (r.anchored) {
            matched = glob_match(r.pattern, rel_str);
        } else {
            const std::string fname = path.filename().string();
            matched = glob_match(r.pattern, fname) || glob_match(r.pattern, rel_str);
        }
        if (matched) {
            ignored = !r.negated;
        }
    }
    return ignored;
}

bool matches_extra_exclude(std::string_view rel_path, std::string_view filename,
                           const std::vector<std::string>& excludes) {
    for (const auto& pat : excludes) {
        if (pat.empty()) continue;
        if (glob_match(pat, rel_path) || glob_match(pat, filename) ||
            rel_path.find(pat) != std::string_view::npos) {
            return true;
        }
    }
    return false;
}

bool try_stat_regular_size(const std::filesystem::path& p, bool follow_symlinks,
                           std::uint64_t& out_size, bool& out_is_symlink, bool& out_is_reg,
                           std::string& out_err) {
    struct stat st{};
    const int rc = follow_symlinks ? ::stat(p.c_str(), &st) : ::lstat(p.c_str(), &st);
    if (rc != 0) {
        char buf[128]{};
#if (_POSIX_C_SOURCE >= 200112L) && !defined(_GNU_SOURCE)
        out_err = (::strerror_r(errno, buf, sizeof(buf)) == 0) ? buf : "stat failed";
#else
        out_err = ::strerror_r(errno, buf, sizeof(buf));
#endif
        return false;
    }
    out_is_symlink = S_ISLNK(st.st_mode);
    out_is_reg = S_ISREG(st.st_mode);
    out_size = static_cast<std::uint64_t>(st.st_size);
    return true;
}

void consider_candidate(const std::filesystem::path& full_path, const std::string& display_path,
                        const ScanOptions& opt, DiscoveryResult& result) {
    std::uint64_t size = 0;
    bool is_symlink = false;
    bool is_reg = false;
    std::string stat_err;
    if (!try_stat_regular_size(full_path, opt.follow_symlinks, size, is_symlink, is_reg,
                               stat_err)) {
        result.errors.push_back({display_path, "stat failed: " + stat_err});
        return;
    }

    if (is_symlink && !opt.follow_symlinks) {
        ++result.files_skipped;
        return;
    }
    if (!is_reg) {
        return;
    }

    ++result.files_discovered;

    if (is_path_excluded(display_path, opt)) {
        ++result.files_skipped;
        return;
    }
    if (size > opt.max_bytes) {
        ++result.files_skipped;
        return;
    }
    if (has_binary_extension(display_path)) {
        ++result.files_skipped;
        return;
    }

    // Check first 8 KiB for NUL byte; record unreadable files as ScanError.
    std::ifstream in(full_path, std::ios::binary);
    if (!in.is_open()) {
        result.errors.push_back({display_path, "permission denied or unable to open file"});
        return;
    }
    std::array<char, kBinaryProbeBytes> probe{};
    in.read(probe.data(), static_cast<std::streamsize>(probe.size()));
    const auto got = static_cast<std::size_t>(in.gcount());
    if (buffer_looks_binary(std::string_view(probe.data(), got))) {
        ++result.files_skipped;
        return;
    }

    result.tasks.push_back(FileTask{full_path, display_path, size});
}

// Path of `dir` relative to its repository root ("" at the root, otherwise ending in '/'), or
// nullopt outside a git work tree. Fingerprints include the file path, so display paths must not
// depend on which subdirectory was scanned.
std::optional<std::string> git_prefix(const std::filesystem::path& dir) {
    auto top = run_subprocess({"git", "rev-parse", "--show-toplevel"}, dir);
    if (!top || top.value().exit_code != 0) return std::nullopt;
    auto res = run_subprocess({"git", "rev-parse", "--show-prefix"}, dir);
    if (!res || res.value().exit_code != 0) return std::nullopt;
    std::string prefix = std::move(res.value().stdout_data);
    if (!prefix.empty() && prefix.back() == '\n') prefix.pop_back();
    return prefix;
}

bool try_git_discover(const std::filesystem::path& target_dir, const ScanOptions& opt,
                      DiscoveryResult& result) {
    const auto prefix = git_prefix(target_dir);
    if (!prefix) return false;

    auto ls = run_subprocess(
        {"git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"}, target_dir);
    if (!ls || ls.value().exit_code != 0) {
        return false;
    }

    result.used_git = true;
    const std::string& data = ls.value().stdout_data;
    std::size_t start = 0;
    while (start < data.size()) {
        const std::size_t end = data.find('\0', start);
        const std::size_t len = (end == std::string::npos) ? (data.size() - start) : (end - start);
        if (len > 0) {
            const std::string rel = data.substr(start, len);
            const auto full = target_dir / rel;
            consider_candidate(full, *prefix + rel, opt, result);
        }
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return true;
}

void walk_dir(const std::filesystem::path& root, const std::filesystem::path& dir,
              const ScanOptions& opt, std::vector<IgnoreRule>& ignore_rules,
              DiscoveryResult& result) {
    const std::size_t prev_rule_count = ignore_rules.size();
    load_ignore_file(dir, ignore_rules);

    std::error_code ec;
    std::filesystem::directory_iterator it(
        dir, std::filesystem::directory_options::skip_permission_denied, ec);
    if (ec) {
        const std::string disp = normalize_display_path(root, dir);
        result.errors.push_back({disp, "unable to read directory: " + ec.message()});
        ignore_rules.resize(prev_rule_count);
        return;
    }

    std::vector<std::filesystem::path> entries;
    for (const auto& entry : it) {
        entries.push_back(entry.path());
    }
    std::sort(entries.begin(), entries.end());

    for (const auto& p : entries) {
        struct stat st{};
        const int rc = opt.follow_symlinks ? ::stat(p.c_str(), &st) : ::lstat(p.c_str(), &st);
        if (rc != 0) {
            result.errors.push_back({normalize_display_path(root, p), "stat failed"});
            continue;
        }
        if (S_ISLNK(st.st_mode) && !opt.follow_symlinks) {
            ++result.files_skipped;
            continue;
        }

        const std::string fname = p.filename().string();
        if (S_ISDIR(st.st_mode)) {
            if (is_builtin_excluded_dir(fname)) continue;
            if (is_ignored_by_rules(ignore_rules, p, true)) continue;
            const std::string disp = normalize_display_path(root, p);
            if (matches_extra_exclude(disp, fname, opt.extra_excludes)) continue;
            walk_dir(root, p, opt, ignore_rules, result);
        } else if (S_ISREG(st.st_mode)) {
            if (is_ignored_by_rules(ignore_rules, p, false)) {
                ++result.files_skipped;
                continue;
            }
            const std::string disp = normalize_display_path(root, p);
            consider_candidate(p, disp, opt, result);
        }
    }

    ignore_rules.resize(prev_rule_count);
}

}  // namespace

bool has_binary_extension(std::string_view path) {
    static const std::unordered_set<std::string_view> kBinaryExts = {
        // Archives
        ".zip",
        ".tar",
        ".gz",
        ".tgz",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
        ".zst",
        // Media / images
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".ico",
        ".webp",
        ".tiff",
        ".svgz",
        ".mp3",
        ".mp4",
        ".wav",
        ".flac",
        ".ogg",
        ".avi",
        ".mkv",
        ".mov",
        ".webm",
        // Fonts / docs
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".pdf",
        // Binaries / objects
        ".o",
        ".obj",
        ".so",
        ".dylib",
        ".dll",
        ".exe",
        ".a",
        ".lib",
        ".class",
        ".pyc",
        ".wasm",
        ".bin",
        ".sqlite",
        ".db",
    };
    const auto slash = path.find_last_of("/\\");
    const auto dot = path.find_last_of('.');
    if (dot == std::string_view::npos || (slash != std::string_view::npos && dot < slash)) {
        return false;
    }
    const std::string ext = to_lower_copy(path.substr(dot));
    return kBinaryExts.find(ext) != kBinaryExts.end();
}

bool is_path_excluded(std::string_view display_path, const ScanOptions& opt) {
    const auto name = display_path.substr(display_path.find_last_of('/') + 1);
    return matches_extra_exclude(display_path, name, opt.extra_excludes);
}

bool buffer_looks_binary(std::string_view content) {
    const std::size_t n = std::min(content.size(), kBinaryProbeBytes);
    return std::memchr(content.data(), '\0', n) != nullptr;
}

bool file_looks_binary(const std::filesystem::path& path) {
    if (has_binary_extension(path.string())) return true;
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) return false;
    std::array<char, kBinaryProbeBytes> probe{};
    in.read(probe.data(), static_cast<std::streamsize>(probe.size()));
    const auto got = static_cast<std::size_t>(in.gcount());
    return buffer_looks_binary(std::string_view(probe.data(), got));
}

std::optional<std::filesystem::path> find_repo_root(const std::filesystem::path& path) {
    std::error_code ec;
    const auto dir = std::filesystem::is_directory(path, ec) ? path : path.parent_path();
    auto res = run_subprocess({"git", "rev-parse", "--show-toplevel"}, dir);
    if (!res || res.value().exit_code != 0) return std::nullopt;
    std::string root = std::move(res.value().stdout_data);
    if (!root.empty() && root.back() == '\n') root.pop_back();
    if (root.empty()) return std::nullopt;
    return std::filesystem::path(root);
}

Result<DiscoveryResult> discover_files(const std::filesystem::path& target_path,
                                       const ScanOptions& opt) {
    std::error_code ec;
    if (!std::filesystem::exists(target_path, ec)) {
        return Result<DiscoveryResult>::err("path does not exist: " + target_path.string());
    }

    DiscoveryResult result;
    if (std::filesystem::is_regular_file(target_path, ec)) {
        const auto prefix = git_prefix(target_path.parent_path());
        consider_candidate(target_path, prefix.value_or("") + target_path.filename().string(), opt,
                           result);
        return Result<DiscoveryResult>::ok(std::move(result));
    }

    if (!std::filesystem::is_directory(target_path, ec)) {
        return Result<DiscoveryResult>::err("target path is not a regular file or directory: " +
                                            target_path.string());
    }

    // Prefer git ls-files when inside a git repository.
    if (try_git_discover(target_path, opt, result)) {
        if (result.files_discovered == 0) {
            result.notes.push_back(target_path.string() +
                                   ": nothing to scan; Git tracks no files here, or ignores them");
        }
        return Result<DiscoveryResult>::ok(std::move(result));
    }

    std::vector<IgnoreRule> ignore_rules;
    walk_dir(target_path, target_path, opt, ignore_rules, result);
    return Result<DiscoveryResult>::ok(std::move(result));
}

}  // namespace sentinel
