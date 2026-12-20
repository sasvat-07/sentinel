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
// Never invokes a shell or system().
Result<CommandOutput> run_subprocess(const std::vector<std::string>& args,
                                     const std::filesystem::path& cwd = {});

}  // namespace sentinel
