#include "sentinel/git/hook_install.hpp"

#include <algorithm>
#include <array>
#include <fstream>
#include <iterator>
#include <optional>
#include <string_view>
#include <utility>

#include "sentinel/git/subprocess.hpp"

namespace sentinel {
namespace {

namespace fs = std::filesystem;

constexpr std::string_view kBegin = "# >>> sentinel >>>\n";
constexpr std::string_view kEnd = "# <<< sentinel <<<\n";
constexpr std::string_view kShebang = "#!/bin/sh\n";
constexpr auto kExecBits = fs::perms::owner_exec | fs::perms::group_exec | fs::perms::others_exec;

std::string shell_quote(const std::string& s) {
    std::string out = "'";
    for (const char c : s) {
        if (c == '\'') {
            out += "'\\''";
        } else {
            out += c;
        }
    }
    return out + "'";
}

// Safe under `set -e` and `set -u`, and falls through on success so the rest of the hook runs.
std::string hook_block(const fs::path& binary) {
    std::string out(kBegin);
    out += R"SH(# Managed by "sentinel hook install". Remove with "sentinel hook remove".
case ",${SKIP:-}," in
*,sentinel,*) echo "sentinel: skipped (SKIP=sentinel)" >&2 ;;
*)
    sentinel_bin=)SH";
    out += shell_quote(binary.string());
    out += R"SH(
    [ -x "$sentinel_bin" ] || sentinel_bin=$(command -v sentinel) || {
        echo "sentinel: not found, so this commit was not scanned and is blocked." >&2
        echo "sentinel: install it, or bypass once with SKIP=sentinel git commit" >&2
        exit 1
    }
    "$sentinel_bin" scan --staged --hook || exit $?
    ;;
esac
)SH";
    out += kEnd;
    return out;
}

Result<fs::path> hook_path(const fs::path& dir) {
    // Handles worktrees and core.hooksPath.
    auto res = run_subprocess({"git", "rev-parse", "--git-path", "hooks"}, dir);
    if (!res) return Result<fs::path>::err(res.error());
    if (res.value().exit_code != 0) {
        return Result<fs::path>::err("not a git repository: " + dir.string());
    }
    std::string out = std::move(res.value().stdout_data);
    if (!out.empty() && out.back() == '\n') out.pop_back();
    return Result<fs::path>::ok(fs::absolute(dir / out).lexically_normal() / "pre-commit");
}

bool is_shell_script(std::string_view text) {
    if (!text.starts_with("#!")) return false;
    std::string_view line = text.substr(2, text.find('\n') - 2);
    // Last word that is not an option: "/bin/sh -e", "/usr/bin/env bash".
    std::string_view interpreter;
    while (!line.empty()) {
        const auto start = line.find_first_not_of(" \t\r");
        if (start == std::string_view::npos) break;
        line.remove_prefix(start);
        const auto word = line.substr(0, line.find_first_of(" \t\r"));
        line.remove_prefix(word.size());
        if (!word.starts_with('-')) interpreter = word;
    }
    interpreter = interpreter.substr(interpreter.find_last_of('/') + 1);
    static constexpr std::array<std::string_view, 5> kShells = {"sh", "bash", "dash", "zsh", "ksh"};
    return std::find(kShells.begin(), kShells.end(), interpreter) != kShells.end();
}

// Remove our block. Returns false if there is none, an error if the markers are damaged.
Result<bool> strip_block(std::string& text) {
    const auto begin = text.find(kBegin);
    if (begin == std::string::npos) return Result<bool>::ok(false);
    const auto end = text.find(kEnd, begin);
    if (end == std::string::npos) {
        return Result<bool>::err("has a damaged sentinel block; edit it by hand");
    }
    text.erase(begin, end + kEnd.size() - begin);
    return Result<bool>::ok(true);
}

Result<std::string> read_text(const fs::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) return Result<std::string>::err("cannot be read");
    return Result<std::string>::ok(
        std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>()));
}

// Write through a temporary file so a failure never leaves a truncated hook.
Result<void> replace_file(const fs::path& path, const std::string& text, fs::perms perms) {
    const fs::path tmp = path.string() + ".sentinel-tmp";
    std::error_code ec;
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    out << text;
    out.close();
    if (out) fs::permissions(tmp, perms, ec);
    if (out && !ec) fs::rename(tmp, path, ec);
    if (!out || ec) {
        std::error_code ignored;
        fs::remove(tmp, ignored);
        return Result<void>::err("cannot be written");
    }
    return Result<void>::ok();
}

}  // namespace

Result<fs::path> install_hook(const fs::path& dir, const fs::path& sentinel_binary) {
    auto located = hook_path(dir);
    if (!located) return located;
    const fs::path path = located.value();
    const auto fail = [&](const std::string& why) {
        return Result<fs::path>::err(path.string() + ": " + why);
    };

    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    if (ec) return fail("cannot create hooks directory: " + ec.message());

    std::string text(kShebang);
    fs::perms perms = fs::perms::owner_all | fs::perms::group_read | fs::perms::others_read;
    const auto status = fs::symlink_status(path, ec);
    if (fs::exists(status)) {
        const std::string advice =
            "; not modified. Add this line to it yourself: sentinel scan --staged --hook";
        if (!fs::is_regular_file(status))
            return fail("existing hook is not a regular file" + advice);
        auto existing = read_text(path);
        if (!existing) return fail(existing.error().message);
        text = std::move(existing.value());
        if (!is_shell_script(text)) return fail("existing hook is not a shell script" + advice);
        // Making it executable would also activate code the user has disabled.
        if ((status.permissions() & fs::perms::owner_exec) == fs::perms::none) {
            return fail("existing hook is disabled (not executable)" + advice);
        }
        if (auto res = strip_block(text); !res) return fail(res.error().message);
        perms = status.permissions();
    }

    // Right after the shebang, because the existing hook may exit early.
    auto first_line = text.find('\n');
    if (first_line == std::string::npos) {
        first_line = text.size();
        text += '\n';
    }
    text.insert(first_line + 1, hook_block(sentinel_binary));
    if (auto res = replace_file(path, text, perms | kExecBits); !res) {
        return fail(res.error().message);
    }
    return Result<fs::path>::ok(path);
}

Result<fs::path> remove_hook(const fs::path& dir) {
    auto located = hook_path(dir);
    if (!located) return located;
    const fs::path path = located.value();
    const auto fail = [&](const std::string& why) {
        return Result<fs::path>::err(path.string() + ": " + why);
    };

    std::error_code ec;
    const auto status = fs::symlink_status(path, ec);
    if (!fs::is_regular_file(status)) return Result<fs::path>::ok({});
    auto existing = read_text(path);
    if (!existing) return fail(existing.error().message);
    std::string text = std::move(existing.value());
    auto stripped = strip_block(text);
    if (!stripped) return fail(stripped.error().message);
    if (!stripped.value()) return Result<fs::path>::ok({});

    if (text == kShebang) {
        if (!fs::remove(path, ec)) return fail("cannot be removed");
    } else if (auto res = replace_file(path, text, status.permissions()); !res) {
        return fail(res.error().message);
    }
    return Result<fs::path>::ok(path);
}

}  // namespace sentinel
