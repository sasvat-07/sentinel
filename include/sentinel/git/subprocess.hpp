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
// Safe to call from several threads at once.
Result<CommandOutput> run_subprocess(const std::vector<std::string>& args,
                                     const std::filesystem::path& cwd = {},
                                     const std::string* stdin_data = nullptr);

}  // namespace sentinel
