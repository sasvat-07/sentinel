#include <catch2/catch_test_macros.hpp>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "git_repo.hpp"
#include "sentinel/git/hook_install.hpp"

namespace fs = std::filesystem;

namespace {

std::string slurp(const fs::path& p) {
    std::ifstream in(p);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void write_exec(const fs::path& p, const std::string& text) {
    std::ofstream(p) << text;
    fs::permissions(p, fs::perms::owner_all);
}

// Install, then check a secret is blocked and the commit passes once it is gone.
void check_gate(const GitRepo& repo, const fs::path& cwd) {
    const auto installed = repo.run({SENTINEL_BINARY_PATH, "hook", "install"}, cwd);
    INFO(installed.stderr_data);
    REQUIRE(installed.exit_code == 0);

    std::ofstream(cwd / "cfg.py") << "k = \"" << fake_aws_key('D') << "\"\n";
    repo.git({"add", "cfg.py"}, cwd);
    const auto blocked = repo.run({"git", "commit", "-qm", "leak"}, cwd);
    REQUIRE(blocked.exit_code != 0);
    const std::string output = blocked.stdout_data + blocked.stderr_data;
    REQUIRE(output.find("commit blocked") != std::string::npos);
    REQUIRE(output.find("cfg.py:1") != std::string::npos);
    REQUIRE(output.find(fake_aws_key('D')) == std::string::npos);

    std::ofstream(cwd / "cfg.py") << "import os\nk = os.environ['K']\n";
    repo.git({"add", "cfg.py"}, cwd);
    repo.git({"commit", "-qm", "clean"}, cwd);
}

}  // namespace

TEST_CASE("Hook blocks a leaking commit and lets a clean one through", "[hook][cli]") {
    const GitRepo repo("hook");

    SECTION("normal repository") {
        check_gate(repo, repo.path);
    }
    SECTION("subdirectory") {
        fs::create_directories(repo.path / "deep/er");
        const auto out = repo.run({SENTINEL_BINARY_PATH, "hook", "install"}, repo.path / "deep/er");
        REQUIRE(out.exit_code == 0);
        REQUIRE(fs::exists(repo.path / ".git/hooks/pre-commit"));
    }
    SECTION("linked worktree") {
        repo.git({"commit", "-q", "--allow-empty", "-m", "root"});
        repo.git({"worktree", "add", "-q", (repo.base / "wt").string()});
        check_gate(repo, repo.base / "wt");
    }
    SECTION("core.hooksPath") {
        repo.git({"config", "core.hooksPath", "my hooks"});
        check_gate(repo, repo.path);
        REQUIRE(fs::exists(repo.path / "my hooks/pre-commit"));
    }
    SECTION("commit -a and commit <path> scan the right index") {
        check_gate(repo, repo.path);
        std::ofstream(repo.path / "cfg.py") << "k = \"" << fake_aws_key('E') << "\"\n";
        REQUIRE(repo.run({"git", "commit", "-qam", "leak"}).exit_code != 0);
        REQUIRE(repo.run({"git", "commit", "-qm", "leak", "cfg.py"}).exit_code != 0);
        // A staged secret that this partial commit leaves out must not block it.
        repo.write("ok.py", "x = 1\n");
        repo.git({"add", "."});
        repo.git({"commit", "-qm", "only ok", "ok.py"});
    }
    SECTION("SKIP=sentinel bypasses") {
        check_gate(repo, repo.path);
        repo.write("cfg.py", "k = \"" + fake_aws_key('F') + "\"\n");
        repo.git({"add", "."});
        REQUIRE(repo.run({"SKIP=lint,sentinel", "git", "commit", "-qm", "skip"}).exit_code == 0);
    }
}

TEST_CASE("Hook blocks when sentinel is missing", "[hook]") {
    const GitRepo repo("missing");
    REQUIRE(sentinel::install_hook(repo.path, "/nonexistent/it's/sentinel").has_value());
    repo.write("a", "x\n");
    repo.git({"add", "."});
    const auto out = repo.run({"PATH=/usr/bin:/bin", "git", "commit", "-qm", "m"});
    REQUIRE(out.exit_code != 0);
    REQUIRE(out.stderr_data.find("not found") != std::string::npos);
}

TEST_CASE("Hook install preserves existing hooks", "[hook]") {
    const GitRepo repo("existing");
    const auto hook = repo.path / ".git/hooks/pre-commit";
    fs::create_directories(hook.parent_path());
    const fs::path bin = SENTINEL_BINARY_PATH;

    SECTION("shell hook keeps its content and still runs; remove restores it exactly") {
        const std::string original = "#!/usr/bin/env bash\nset -eu\ntouch ran\nexit 0\n";
        write_exec(hook, original);
        REQUIRE(sentinel::install_hook(repo.path, bin).has_value());
        const std::string once = slurp(hook);
        REQUIRE(sentinel::install_hook(repo.path, bin).has_value());
        REQUIRE(slurp(hook) == once);

        repo.write("a", "k = \"" + fake_aws_key('G') + "\"\n");
        repo.git({"add", "a"});
        REQUIRE(repo.run({"git", "commit", "-qm", "m"}).exit_code != 0);
        repo.write("a", "x\n");
        repo.git({"add", "a"});
        repo.git({"commit", "-qm", "m"});
        REQUIRE(fs::exists(repo.path / "ran"));

        REQUIRE(sentinel::remove_hook(repo.path).has_value());
        REQUIRE(slurp(hook) == original);
    }
    SECTION("our own hook is deleted on remove") {
        REQUIRE(sentinel::install_hook(repo.path, bin).has_value());
        REQUIRE(sentinel::remove_hook(repo.path).value() == hook);
        REQUIRE_FALSE(fs::exists(hook));
        REQUIRE(sentinel::remove_hook(repo.path).value().empty());
    }
    SECTION("non-shell, disabled, symlinked and damaged hooks are refused untouched") {
        write_exec(hook, "#!/usr/bin/env python3\nprint(1)\n");
        REQUIRE_FALSE(sentinel::install_hook(repo.path, bin).has_value());
        REQUIRE(slurp(hook) == "#!/usr/bin/env python3\nprint(1)\n");

        write_exec(hook, "#!/bin/sh\nexit 1\n");
        fs::permissions(hook, fs::perms::owner_read | fs::perms::owner_write);
        REQUIRE_FALSE(sentinel::install_hook(repo.path, bin).has_value());

        write_exec(hook, "#!/bin/sh\n# >>> sentinel >>>\necho hi\n");
        REQUIRE_FALSE(sentinel::install_hook(repo.path, bin).has_value());
        REQUIRE_FALSE(sentinel::remove_hook(repo.path).has_value());

        fs::remove(hook);
        write_exec(repo.path / "real.sh", "#!/bin/sh\n");
        fs::create_symlink(repo.path / "real.sh", hook);
        REQUIRE_FALSE(sentinel::install_hook(repo.path, bin).has_value());
        REQUIRE(slurp(repo.path / "real.sh") == "#!/bin/sh\n");
    }
}
