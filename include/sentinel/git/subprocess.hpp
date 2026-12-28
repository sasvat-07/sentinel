#pragma once

#include <filesystem>
#include <string>
#include <vector>

#include "sentinel/core/result.hpp"

namespace sentinel {

struct CommandOutput {
    int exit_code = -1;
    std::string stdout_data;
    std::string stderr_data;
};

// Spawn an executable directly via posix_spawn with stdout/stderr pipes.
// Never invokes a shell or system(). The child inherits the environment, so GIT_INDEX_FILE set by
// `git commit` reaches our git calls. stdin is `stdin_data` if given, otherwise /dev/null.
// `extra_env` holds NAME=value entries that replace inherited ones. Safe to call from several
// threads at once.
Result<CommandOutput> run_subprocess(const std::vector<std::string>& args,
                                     const std::filesystem::path& cwd = {},
                                     const std::string* stdin_data = nullptr,
                                     const std::vector<std::string>& extra_env = {});

// Run git so that the repository's own config cannot make it run a program or use the network. Use
// this for every git call: a repository received from someone else may carry a hostile .git/config.
Result<CommandOutput> run_git(std::vector<std::string> args, const std::filesystem::path& cwd,
                              const std::string* stdin_data = nullptr);

}  // namespace sentinel
