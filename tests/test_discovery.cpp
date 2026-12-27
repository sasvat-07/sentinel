#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <catch2/catch_test_macros.hpp>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "sentinel/git/subprocess.hpp"
#include "sentinel/scanner/file_discovery.hpp"
#include "sentinel/scanner/parallel_scan.hpp"

namespace {

namespace fs = std::filesystem;

struct TempDir {
    fs::path path;
    explicit TempDir(const std::string& tag) {
        static std::atomic<int> counter{0};
        path =
            fs::temp_directory_path() / ("sentinel_test_" + tag + "_" + std::to_string(::getpid()) +
                                         "_" + std::to_string(++counter));
        fs::remove_all(path);
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        // Restore permissions on any locked subdirs before removal.
        for (const auto& entry : fs::recursive_directory_iterator(
                 path, fs::directory_options::skip_permission_denied, ec)) {
            ::chmod(entry.path().c_str(), 0755);
        }
        ::chmod(path.c_str(), 0755);
        fs::remove_all(path, ec);
    }
};

void write_text(const fs::path& p, const std::string& content) {
    fs::create_directories(p.parent_path());
    std::ofstream out(p, std::ios::binary);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
}

std::vector<std::string> display_paths(const sentinel::DiscoveryResult& d) {
    std::vector<std::string> out;
    for (const auto& t : d.tasks) out.push_back(t.display_path);
    std::sort(out.begin(), out.end());
    return out;
}

}  // namespace

TEST_CASE("Discovery handles nested ignores, symlinks, binaries, and size cap", "[discovery]") {
    TempDir tmp("tree");
    write_text(tmp.path / ".sentinelignore", "*.log\nignored_dir/\n");
    write_text(tmp.path / "keep.cpp", "int main() {}\n");
    write_text(tmp.path / "debug.log", "noise\n");
    write_text(tmp.path / "ignored_dir/secret.txt", "skip\n");
    write_text(tmp.path / "node_modules/pkg/index.js", "skip\n");
    write_text(tmp.path / "sub/.sentinelignore", "local.tmp\n");
    write_text(tmp.path / "sub/local.tmp", "skip\n");
    write_text(tmp.path / "sub/ok.py", "print(1)\n");
    write_text(tmp.path / "sub/image.png", "fake png bytes\n");
    write_text(tmp.path / "sub/nul.dat", std::string("abc\0def", 7));
    write_text(tmp.path / "sub/big.txt", std::string(2048, 'x'));
    fs::create_directories(tmp.path / "empty_dir");

    std::error_code ec;
    fs::create_symlink(tmp.path / "keep.cpp", tmp.path / "link.cpp", ec);

    sentinel::ScanOptions opt;
    opt.max_bytes = 1024;
    auto res = sentinel::discover_files(tmp.path, opt);
    REQUIRE(res.has_value());
    REQUIRE_FALSE(res.value().used_git);

    const auto paths = display_paths(res.value());
    REQUIRE(paths == std::vector<std::string>{".sentinelignore", "keep.cpp", "sub/.sentinelignore",
                                              "sub/nul.dat", "sub/ok.py"});

    // Content is only looked at by the scan stage, which skips the file with a NUL byte.
    auto rules = sentinel::RuleSet::compile({});
    const auto scanned =
        sentinel::scan_files(res.value().tasks, rules.value(), opt, sentinel::StopFlag{});
    REQUIRE(scanned.files_scanned == 4);
    REQUIRE(scanned.files_skipped == 1);
}

TEST_CASE("Discovery handles empty and unreadable directories", "[discovery]") {
    TempDir tmp("unreadable");
    fs::create_directories(tmp.path / "empty");
    const auto locked = tmp.path / "locked";
    write_text(locked / "hidden.txt", "secret\n");
    ::chmod(locked.c_str(), 0000);

    // If running as root, chmod 0000 still allows reading — only assert error for non-root.
    sentinel::ScanOptions opt;
    auto res = sentinel::discover_files(tmp.path, opt);
    ::chmod(locked.c_str(), 0755);
    REQUIRE(res.has_value());
    if (::geteuid() != 0) {
        REQUIRE(res.value().tasks.empty());
    }
}

TEST_CASE("Discovery uses git ls-files inside a git repository", "[discovery]") {
    TempDir tmp("git");
    auto init = sentinel::run_subprocess({"git", "init", "-q"}, tmp.path);
    REQUIRE(init.has_value());
    REQUIRE(init.value().exit_code == 0);

    write_text(tmp.path / ".gitignore", "ignored.txt\n");
    write_text(tmp.path / "tracked.txt", "hello world\n");
    write_text(tmp.path / "untracked.txt", "hello too\n");
    write_text(tmp.path / "ignored.txt", "should not appear\n");

    auto add = sentinel::run_subprocess({"git", "add", "tracked.txt", ".gitignore"}, tmp.path);
    REQUIRE(add.has_value());
    REQUIRE(add.value().exit_code == 0);

    sentinel::ScanOptions opt;
    auto res = sentinel::discover_files(tmp.path, opt);
    REQUIRE(res.has_value());
    REQUIRE(res.value().used_git);

    const auto paths = display_paths(res.value());
    REQUIRE(paths == std::vector<std::string>{".gitignore", "tracked.txt", "untracked.txt"});
}
