#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <catch2/catch_test_macros.hpp>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

#include "sentinel/core/parallel.hpp"
#include "sentinel/core/ruleset.hpp"
#include "sentinel/detector/starter_rules.hpp"
#include "sentinel/report/json_reporter.hpp"
#include "sentinel/scanner/file_discovery.hpp"
#include "sentinel/scanner/parallel_scan.hpp"

extern char** environ;

namespace {

namespace fs = std::filesystem;

const std::string kAws = std::string("AK") + "IA" + "0123456789ABCDEF";

// Mixed workload: many tiny files, a few large ones, one unreadable.
struct Tree {
    fs::path path;
    explicit Tree(const std::string& tag, int files = 60) {
        path = fs::temp_directory_path() / ("sentinel_par_" + tag + std::to_string(::getpid()));
        fs::remove_all(path);
        fs::create_directories(path);
        for (int i = 0; i < files; ++i) {
            std::ofstream out(path / ("f" + std::to_string(i) + ".txt"));
            const int lines = i % 20 == 0 ? 2000 : 5;
            for (int l = 0; l < lines; ++l) out << "plain line " << l << "\n";
            if (i % 3 == 0) out << "k = \"" << kAws << "\"\n";
            if (i % 5 == 0) out << "h = \"0123456789abcdef0123456789abcdef\"\n";
        }
        std::ofstream(path / "locked.txt") << "x\n";
        ::chmod((path / "locked.txt").c_str(), 0000);
    }
    ~Tree() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    // Built by hand, bypassing discovery, so the unreadable file reaches the parallel loop.
    std::vector<sentinel::FileTask> tasks() const {
        std::vector<sentinel::FileTask> out;
        for (const auto& e : fs::directory_iterator(path)) {
            out.push_back({e.path(), e.path().filename().string(), fs::file_size(e.path())});
        }
        return out;
    }
};

sentinel::RuleSet make_rules() {
    auto rs = sentinel::RuleSet::compile(sentinel::starter_rules(), sentinel::default_allowlist());
    REQUIRE(rs.has_value());
    return std::move(rs.value());
}

}  // namespace

TEST_CASE("Parallel scan output does not depend on thread count", "[parallel]") {
    const Tree tree("det");
    const auto rules = make_rules();
    const sentinel::StopFlag stop;

    std::string expected;
    for (int round = 0; round < 40; ++round) {
        for (const int workers : {1, 2, 4, 8, 16}) {
            sentinel::ScanOptions opt;
            opt.workers = workers;
            auto tasks = tree.tasks();
            const auto res = sentinel::scan_files(tasks, rules, opt, stop);
            if (par_enabled()) REQUIRE(res.timings.threads == workers);
            const std::string json = sentinel::format_json_report(res);
            if (expected.empty()) {
                REQUIRE(res.findings.size() == 32);
                if (::geteuid() != 0) REQUIRE(res.errors.size() == 1);
                expected = json;
            }
            REQUIRE(json == expected);
        }
    }

    // Far more threads than cores.
    sentinel::ScanOptions opt;
    opt.workers = 64;
    auto tasks = tree.tasks();
    REQUIRE(sentinel::format_json_report(sentinel::scan_files(tasks, rules, opt, stop)) ==
            expected);
}

TEST_CASE("Small scans stay serial", "[parallel]") {
    const Tree tree("small", 10);
    const auto rules = make_rules();
    const sentinel::StopFlag stop;
    sentinel::ScanOptions opt;
    opt.workers = 8;
    auto tasks = tree.tasks();
    REQUIRE(sentinel::scan_files(tasks, rules, opt, stop).timings.threads == 1);
}

TEST_CASE("A requested stop skips remaining files", "[parallel]") {
    const Tree tree("stop");
    const auto rules = make_rules();
    sentinel::StopFlag stop;
    stop.request();
    sentinel::ScanOptions opt;
    opt.workers = 4;
    auto tasks = tree.tasks();
    const auto res = sentinel::scan_files(tasks, rules, opt, stop);
    REQUIRE(res.interrupted);
    REQUIRE(res.files_scanned == 0);
}

TEST_CASE("Worker count precedence", "[parallel]") {
    REQUIRE(sentinel::resolve_workers(3) == 3);
    REQUIRE(sentinel::resolve_workers(1000000) == 256);
    REQUIRE(sentinel::resolve_workers(0) >= 1);
}

TEST_CASE("SIGINT exits 130 with a well-formed report", "[parallel][cli]") {
    const Tree tree("sigint", 400);
    const std::string bin = SENTINEL_BINARY_PATH;
    const fs::path out_file = tree.path.string() + ".json";

    int err_pipe[2];
    REQUIRE(::pipe(err_pipe) == 0);
    posix_spawn_file_actions_t fa;
    ::posix_spawn_file_actions_init(&fa);
    ::posix_spawn_file_actions_addopen(&fa, STDOUT_FILENO, out_file.c_str(),
                                       O_CREAT | O_TRUNC | O_WRONLY, 0600);
    ::posix_spawn_file_actions_adddup2(&fa, err_pipe[1], STDERR_FILENO);
    ::posix_spawn_file_actions_addclose(&fa, err_pipe[0]);
    std::vector<std::string> args{bin, "scan", tree.path.string(), "--format", "json", "--verbose"};
    std::vector<char*> argv;
    for (auto& a : args) argv.push_back(a.data());
    argv.push_back(nullptr);
    pid_t pid = -1;
    REQUIRE(::posix_spawn(&pid, bin.c_str(), &fa, nullptr, argv.data(), environ) == 0);
    ::posix_spawn_file_actions_destroy(&fa);
    ::close(err_pipe[1]);

    // --verbose prints before discovery starts, after signal handlers are installed.
    char c = 0;
    REQUIRE(::read(err_pipe[0], &c, 1) == 1);
    ::kill(pid, SIGINT);
    while (::read(err_pipe[0], &c, 1) > 0) {
    }
    ::close(err_pipe[0]);
    int status = 0;
    REQUIRE(::waitpid(pid, &status, 0) == pid);
    REQUIRE(WIFEXITED(status));
    REQUIRE(WEXITSTATUS(status) == 130);

    std::ifstream in(out_file);
    const auto doc = nlohmann::json::parse(in);
    fs::remove(out_file);
    REQUIRE(doc["interrupted"] == true);
}
