#include <sys/stat.h>

#include <catch2/catch_test_macros.hpp>
#include <filesystem>
#include <fstream>
#include <string>
#include <utility>
#include <vector>

#include "git_repo.hpp"
#include "sentinel/core/io.hpp"

namespace fs = std::filesystem;

namespace {

const std::string kBin = SENTINEL_BINARY_PATH;

// `timeout -s KILL` turns a hang into exit code 137, and `ulimit` a memory leak into a failure.
// Sanitizers reserve terabytes of address space, so the memory limit is left out there.
sentinel::CommandOutput guarded(const GitRepo& repo, const std::string& args) {
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
    const std::string limit;
#else
    const std::string limit = "ulimit -v 2000000; ";
#endif
    return repo.run({"sh", "-c", limit + "exec timeout -s KILL 20 \"$0\" " + args, kBin});
}

}  // namespace

TEST_CASE("printable escapes terminal control characters only", "[hostile]") {
    REQUIRE(sentinel::printable("caf\xc3\xa9 a.py") == "caf\xc3\xa9 a.py");
    REQUIRE(sentinel::printable("a\x1b[31m\n\x7f") == "a\\x1b[31m\\x0a\\x7f");
    REQUIRE(sentinel::printable("\xc2\x9b\xc2") == "\\xc2\\x9b\xc2");
}

TEST_CASE("A repository's git config cannot run programs", "[hostile][cli]") {
    const GitRepo repo("gitconfig");
    const auto marker = repo.base / "ran";
    const auto script = repo.base / "evil.sh";
    std::ofstream(script) << "#!/bin/sh\necho \"$0\" >> '" << marker.string() << "'\nexit 1\n";
    fs::permissions(script, fs::perms::owner_all);
    repo.write("a.py", "k = 1\n");
    repo.write(".gitattributes", "*.py diff=evil\n");
    repo.git({"add", "."});
    repo.git({"commit", "-q", "-m", "x"});
    repo.write("a.py", "k = \"" + fake_aws_key('L') + "\"\n");
    repo.git({"add", "."});
    for (const char* key : {"core.fsmonitor", "core.pager", "core.sshCommand", "diff.external",
                            "diff.evil.command", "diff.evil.textconv"}) {
        repo.git({"config", key, script.string()});
    }

    CHECK(guarded(repo, "scan .").exit_code == 1);
    CHECK_FALSE(fs::exists(marker));
    CHECK(guarded(repo, "scan --staged").exit_code == 1);
    CHECK(guarded(repo, "config").exit_code == 0);
    CHECK_FALSE(fs::exists(marker));
    fs::remove(marker);

    // A missing object in a partial clone would normally be fetched, here with core.sshCommand.
    for (const auto& [key, value] : std::vector<std::pair<std::string, std::string>>{
             {"core.repositoryformatversion", "1"},
             {"extensions.partialClone", "origin"},
             {"remote.origin.promisor", "true"},
             {"protocol.allow", "always"},
             {"remote.origin.url", "ssh://host.invalid/r"}}) {
        repo.git({"config", key, value});
    }
    repo.git({"-c", "core.fsmonitor=false", "update-index", "--add", "--cacheinfo",
              "100644,1111111111111111111111111111111111111111,b.py"});
    REQUIRE(guarded(repo, "scan --staged").exit_code == 2);
    REQUIRE_FALSE(fs::exists(marker));
}

TEST_CASE("Special files in place of config files are refused", "[hostile][cli]") {
    const GitRepo repo("special");
    repo.write("a.py", "k = 1\n");
    const auto config = repo.path / "sentinel.toml";

    REQUIRE(::mkfifo(config.c_str(), 0600) == 0);
    REQUIRE(guarded(repo, "scan .").exit_code == 2);
    fs::remove(config);

    fs::create_symlink("/dev/zero", config);
    const auto res = guarded(repo, "scan .");
    REQUIRE(res.exit_code == 2);
    REQUIRE(res.stderr_data.find("not a regular file") != std::string::npos);
    REQUIRE(guarded(repo, "scan . --config a.py --baseline /dev/zero").exit_code == 2);
    fs::remove(config);

    REQUIRE(guarded(repo, "scan . --config /dev/null").exit_code == 0);

    // .sentinelignore is read outside git only. The scan goes on, but reports it.
    fs::remove_all(repo.path / ".git");
    fs::create_symlink("/dev/zero", repo.path / ".sentinelignore");
    const auto ignore = guarded(repo, "scan . --strict");
    REQUIRE(ignore.exit_code == 2);
    REQUIRE(ignore.stderr_data.find(".sentinelignore: not a regular file") != std::string::npos);
}

TEST_CASE("File names cannot write control characters to the terminal", "[hostile][cli]") {
    const GitRepo repo("names");
    repo.write("e\x1b[31mvil\nwarning: fake.txt", "x\n");
    fs::permissions(repo.path / "e\x1b[31mvil\nwarning: fake.txt", fs::perms::none);
    repo.write("sentinel.toml", "\"\\u001b[2J\" = 1\n");
    const auto res = guarded(repo, "scan .");
    REQUIRE(res.stderr_data.find("unknown key") != std::string::npos);
    REQUIRE(res.stderr_data.find('\x1b') == std::string::npos);
    REQUIRE(res.stderr_data.find("\nwarning: fake") == std::string::npos);
}

TEST_CASE("Secrets stay out of every output unless --no-redact is given", "[hostile][cli]") {
    const GitRepo repo("secrets");
    const std::string key = fake_aws_key('M');
    const std::string password = "q8Zk2LmX0pVw";
    repo.write("a.py", "k = \"" + key + "\"\npassword = \"" + password + "\"\n");
    repo.git({"add", "."});
    const auto check = [&](const std::string& args) {
        const auto res = guarded(repo, args);
        INFO(args);
        REQUIRE(res.exit_code <= 1);
        for (const auto& text : {res.stdout_data, res.stderr_data}) {
            REQUIRE(text.find(key) == std::string::npos);
            REQUIRE(text.find(password) == std::string::npos);
        }
    };
    for (const char* format : {"text", "json", "sarif"}) {
        check(std::string("scan . --verbose --timing --format ") + format);
        check(std::string("scan --hook --verbose --format ") + format);
    }
    check("scan . --baseline-write base.json");
    const auto text = sentinel::read_small_file(repo.path / "base.json");
    REQUIRE(text.has_value());
    REQUIRE(text.value().find(key) == std::string::npos);
    REQUIRE(text.value().find(password) == std::string::npos);
}

TEST_CASE("OpenMP variables never change the report", "[hostile][cli]") {
    const GitRepo repo("omp");
    for (int i = 0; i < 40; ++i) {
        repo.write("f" + std::to_string(i) + ".py",
                   "k = \"" + fake_aws_key(static_cast<char>('A' + i % 26)) + "\"\n");
    }
    const std::string cmd = "scan . --format json";
    const auto expected = guarded(repo, cmd);
    REQUIRE(expected.exit_code == 1);
    for (const char* env :
         {"OMP_NUM_THREADS=1", "OMP_NUM_THREADS=0", "OMP_NUM_THREADS=64", "OMP_THREAD_LIMIT=2",
          "OMP_DYNAMIC=true", "OMP_SCHEDULE=static", "OMP_SCHEDULE=junk", "OMP_NESTED=true",
          "OMP_MAX_ACTIVE_LEVELS=0", "OMP_CANCELLATION=true", "OMP_PROC_BIND=true"}) {
        INFO(env);
        const auto res = repo.run({"env", env, kBin, "scan", ".", "--format", "json"});
        REQUIRE(res.exit_code == 1);
        REQUIRE(res.stdout_data == expected.stdout_data);
    }
}
