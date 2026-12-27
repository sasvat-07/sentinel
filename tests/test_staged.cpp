#include <catch2/catch_test_macros.hpp>
#include <filesystem>
#include <string>
#include <vector>

#include "git_repo.hpp"
#include "sentinel/git/git_utils.hpp"

using Found = std::vector<std::string>;

TEST_CASE("Diff parser maps added lines", "[staged]") {
    const auto res = sentinel::parse_unified_diff(
        "diff --git a/f b/f\n"
        "index aaa..bbb 100644\n"
        "--- a/f\n+++ b/f\n"
        "@@ -1,0 +2,2 @@ ctx\n+one\n+two\n"
        "@@ -5 +7 @@\n-@@ -1 +1 @@\n+diff --git a/x b/x\n\\ No newline at end of file\n"
        "@@ -9,2 +10,0 @@\n-x\n-y\n"
        "diff --git a/g b/g\n"
        "index ccc..ddd 100644\n"
        "@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n");
    REQUIRE(res.has_value());
    const auto& s = res.value();
    REQUIRE(s.size() == 2);
    REQUIRE(s[0].old_blob == "aaa");
    REQUIRE(s[0].new_blob == "bbb");
    REQUIRE(s[0].added.size() == 2);
    REQUIRE(s[0].added[0].first == 2);
    REQUIRE(s[0].added[0].last == 3);
    REQUIRE(s[0].added[1].first == 7);
    REQUIRE(s[1].added.size() == 1);
    REQUIRE(s[1].added[0].first == 2);

    for (const char* bad :
         {"diff --git a/a b/a\n@@ -0,0 +0,1 @@\n+x\n", "@@ -1 +1 @@\n",
          "diff --git a b\n@@ -1 +x @@\n", "diff --git a b\n@@ -1 +1 @@\n+a\n",
          "diff --git a b\n@@ -0,0 +1 @@\n?\n", "diff --git a b\n@@ -1 +1,99999999999 @@\n",
          "diff --git a b\n@@ -1 +4294967295,9 @@\n", "diff --git a b\nindex zzz\n"}) {
        INFO(bad);
        REQUIRE_FALSE(sentinel::parse_unified_diff(bad).has_value());
    }
}

TEST_CASE("Staged scan reads the index and only added lines", "[staged][cli]") {
    const GitRepo repo("staged");
    const std::string old_key = "old = \"" + fake_aws_key('B') + "\"\n";
    const std::string new_key = "new = \"" + fake_aws_key('C') + "\"\n";

    REQUIRE(repo.staged().empty());  // empty repository, no HEAD

    repo.write("a.py", "x = 1\n" + old_key);
    repo.git({"add", "."});
    REQUIRE(repo.staged() == Found{"a.py:2"});  // first commit, still no HEAD
    repo.git({"commit", "-qm", "init"});
    REQUIRE(repo.staged().empty());

    SECTION("a secret already committed is not reported again") {
        repo.write("a.py", "x = 2\ny = 3\n" + old_key);
        repo.git({"add", "."});
        REQUIRE(repo.staged().empty());
    }
    SECTION("staged secret is found even after the working copy is cleaned") {
        repo.write("a.py", "x = 1\n" + old_key + new_key);
        repo.git({"add", "."});
        repo.write("a.py", "x = 1\n");
        REQUIRE(repo.staged() == Found{"a.py:3"});
    }
    SECTION("an unstaged secret is not reported") {
        repo.write("a.py", "x = 5\n" + old_key);
        repo.git({"add", "."});
        repo.write("a.py", "x = 5\n" + old_key + new_key);
        REQUIRE(repo.staged().empty());
    }
    SECTION("rename reports only new lines") {
        std::string body = old_key;
        for (int i = 0; i < 30; ++i) body += "line " + std::to_string(i) + "\n";
        repo.write("a.py", body);
        repo.git({"commit", "-qam", "grow"});
        repo.git({"mv", "a.py", "b.py"});
        REQUIRE(repo.staged().empty());
        repo.write("b.py", body + new_key);
        repo.git({"add", "."});
        REQUIRE(repo.staged() == Found{"b.py:32"});
    }
    SECTION("deletions and mode changes are fine") {
        repo.write("run.sh", new_key);
        repo.git({"add", "."});
        repo.git({"commit", "-qm", "x"});
        repo.git({"update-index", "--chmod=+x", "run.sh"});
        repo.git({"rm", "-q", "a.py"});
        REQUIRE(repo.staged().empty());
    }
    SECTION("unusual file names") {
        for (const char* name : {"with space.py", "new\nline.py", "star*.py", ":(top)x.py",
                                 "-dash.py", "quo\"te.py", "\xc3\xa9.py"}) {
            repo.write(name, "a\n");
        }
        repo.git({"add", "-A"});
        repo.git({"commit", "-qm", "names"});
        for (const char* name : {"with space.py", "new\nline.py", "star*.py", ":(top)x.py",
                                 "-dash.py", "quo\"te.py", "\xc3\xa9.py"}) {
            repo.write(name, "a\n" + new_key);
        }
        repo.git({"add", "-A"});
        REQUIRE(repo.staged().size() == 7);
    }
    SECTION("git config and attributes cannot hide added lines") {
        repo.write(".gitattributes", "*.py -diff\n");
        repo.git({"config", "diff.noprefix", "true"});
        repo.git({"config", "color.ui", "always"});
        repo.git({"config", "diff.context", "9"});
        repo.git({"config", "diff.interHunkContext", "9"});
        repo.git({"config", "diff.external", "false"});
        repo.git({"config", "diff.renames", "copies"});
        repo.write("a.py", "x = 1\n" + old_key + new_key);
        repo.git({"add", "."});
        REQUIRE(repo.staged() == Found{"a.py:3"});
    }
    SECTION("symlinks and submodules are skipped, a symlink turned file is scanned") {
        namespace fs = std::filesystem;
        fs::create_symlink("a.py", repo.path / "link");
        fs::create_directories(repo.base / "sub");
        repo.git({"init", "-q"}, repo.base / "sub");
        repo.git({"-c", "user.name=T", "-c", "user.email=t@example.invalid", "commit", "-q",
                  "--allow-empty", "-m", "s"},
                 repo.base / "sub");
        repo.git({"-c", "protocol.file.allow=always", "submodule", "--quiet", "add",
                  (repo.base / "sub").string(), "mod"});
        repo.git({"add", "."});
        REQUIRE(repo.staged().empty());
        repo.git({"commit", "-qm", "links"});
        fs::remove(repo.path / "link");
        repo.write("link", new_key);
        repo.git({"add", "."});
        REQUIRE(repo.staged() == Found{"link:1"});
    }
    SECTION("filters apply and fingerprints match a full scan") {
        repo.write("big.txt", std::string(3000, 'x') + "\n" + new_key);
        repo.write("skip/me.py", new_key);
        repo.write("nul.dat", std::string("a\0b\n", 4) + new_key);
        repo.git({"add", "."});
        REQUIRE(repo.staged({"--exclude", "skip/*", "--max-size", "0.002"}).empty());

        const auto base = (repo.base / "base.json").string();
        REQUIRE(repo.run({SENTINEL_BINARY_PATH, "scan", "--baseline-write", base}).exit_code == 0);
        REQUIRE(repo.staged({"--baseline", base}).empty());
    }
    SECTION("many files go through the parallel path") {
        for (int i = 0; i < 40; ++i) repo.write("d/f" + std::to_string(i) + ".py", new_key);
        repo.git({"add", "."});
        REQUIRE(repo.staged({"-j", "4"}).size() == 40);
    }
}

TEST_CASE("Staged scan outside a repository fails", "[staged][cli]") {
    const GitRepo repo("norepo");
    const auto out = repo.run({SENTINEL_BINARY_PATH, "scan", "--staged"}, repo.base);
    REQUIRE(out.exit_code == 2);
}
