#include "sentinel/git/subprocess.hpp"

#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

extern char** environ;

namespace sentinel {
namespace {

struct FdGuard {
    int fd = -1;
    explicit FdGuard(int f = -1) : fd(f) {}
    ~FdGuard() {
        if (fd >= 0) ::close(fd);
    }
    FdGuard(const FdGuard&) = delete;
    FdGuard& operator=(const FdGuard&) = delete;
    int release() {
        const int tmp = fd;
        fd = -1;
        return tmp;
    }
};

std::string errno_message(int err) {
    char buf[128]{};
    // Thread-safe GNU/POSIX strerror_r
#if (_POSIX_C_SOURCE >= 200112L) && !defined(_GNU_SOURCE)
    if (::strerror_r(err, buf, sizeof(buf)) == 0) {
        return buf;
    }
    return "errno " + std::to_string(err);
#else
    return ::strerror_r(err, buf, sizeof(buf));
#endif
}

}  // namespace

Result<CommandOutput> run_subprocess(const std::vector<std::string>& args,
                                     const std::filesystem::path& cwd,
                                     const std::string* stdin_data,
                                     const std::vector<std::string>& extra_env) {
    if (args.empty()) {
        return Result<CommandOutput>::err("run_subprocess called with empty arguments");
    }

    int out_pipe[2]{-1, -1};
    int err_pipe[2]{-1, -1};
    if (::pipe2(out_pipe, O_CLOEXEC) != 0) {
        return Result<CommandOutput>::err("pipe(stdout) failed: " + errno_message(errno), errno);
    }
    FdGuard out_read(out_pipe[0]);
    FdGuard out_write(out_pipe[1]);

    if (::pipe2(err_pipe, O_CLOEXEC) != 0) {
        return Result<CommandOutput>::err("pipe(stderr) failed: " + errno_message(errno), errno);
    }
    FdGuard err_read(err_pipe[0]);
    FdGuard err_write(err_pipe[1]);

    // An in-memory file cannot deadlock the way writing to a stdin pipe can.
    FdGuard in_file;
    if (stdin_data != nullptr) {
        in_file.fd = ::memfd_create("sentinel-stdin", MFD_CLOEXEC);
        std::size_t done = 0;
        while (in_file.fd >= 0 && done < stdin_data->size()) {
            const ssize_t n =
                ::write(in_file.fd, stdin_data->data() + done, stdin_data->size() - done);
            if (n > 0) {
                done += static_cast<std::size_t>(n);
            } else if (errno != EINTR) {
                break;
            }
        }
        if (in_file.fd < 0 || done < stdin_data->size() || ::lseek(in_file.fd, 0, SEEK_SET) != 0) {
            return Result<CommandOutput>::err("unable to prepare stdin: " + errno_message(errno),
                                              errno);
        }
    }

    // Every descriptor above is close-on-exec, so only the dup2 targets reach the child, even when
    // another thread spawns at the same time.
    posix_spawn_file_actions_t actions;
    ::posix_spawn_file_actions_init(&actions);

    int rc = 0;
    if (!cwd.empty()) {
        rc = ::posix_spawn_file_actions_addchdir_np(&actions, cwd.c_str());
        if (rc != 0) {
            ::posix_spawn_file_actions_destroy(&actions);
            return Result<CommandOutput>::err("posix_spawn chdir failed: " + errno_message(rc), rc);
        }
    }
    ::posix_spawn_file_actions_adddup2(&actions, out_write.fd, STDOUT_FILENO);
    ::posix_spawn_file_actions_adddup2(&actions, err_write.fd, STDERR_FILENO);

    if (stdin_data != nullptr) {
        ::posix_spawn_file_actions_adddup2(&actions, in_file.fd, STDIN_FILENO);
    } else {
        ::posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    }

    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (const auto& a : args) {
        argv.push_back(const_cast<char*>(a.c_str()));
    }
    argv.push_back(nullptr);

    std::vector<char*> env;
    for (char** var = environ; *var != nullptr; ++var) {
        const std::string_view current(*var);
        const auto name = current.substr(0, current.find('=') + 1);
        if (std::none_of(extra_env.begin(), extra_env.end(),
                         [&](const std::string& e) { return e.starts_with(name); })) {
            env.push_back(*var);
        }
    }
    for (const auto& e : extra_env) env.push_back(const_cast<char*>(e.c_str()));
    env.push_back(nullptr);

    pid_t pid = -1;
    rc = ::posix_spawnp(&pid, argv[0], &actions, nullptr, argv.data(), env.data());
    ::posix_spawn_file_actions_destroy(&actions);

    // Close write ends in the parent regardless of spawn result.
    out_write.~FdGuard();
    new (&out_write) FdGuard(-1);
    err_write.~FdGuard();
    new (&err_write) FdGuard(-1);

    if (rc != 0) {
        return Result<CommandOutput>::err(
            "posix_spawnp('" + args[0] + "') failed: " + errno_message(rc), rc);
    }

    // Read both stdout and stderr concurrently with poll() to avoid pipe deadlock.
    CommandOutput output;
    ::fcntl(out_read.fd, F_SETFL, O_NONBLOCK);
    ::fcntl(err_read.fd, F_SETFL, O_NONBLOCK);

    struct pollfd pfds[2]{};
    pfds[0].fd = out_read.fd;
    pfds[0].events = POLLIN;
    pfds[1].fd = err_read.fd;
    pfds[1].events = POLLIN;

    char buf[8192];
    int open_fds = 2;
    while (open_fds > 0) {
        const int prc = ::poll(pfds, 2, -1);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < 2; ++i) {
            if (pfds[i].fd < 0) continue;
            if (pfds[i].revents & (POLLIN | POLLHUP | POLLERR)) {
                while (true) {
                    const ssize_t n = ::read(pfds[i].fd, buf, sizeof(buf));
                    if (n > 0) {
                        if (i == 0) {
                            output.stdout_data.append(buf, static_cast<std::size_t>(n));
                        } else {
                            output.stderr_data.append(buf, static_cast<std::size_t>(n));
                        }
                    } else if (n == 0) {
                        pfds[i].fd = -1;
                        --open_fds;
                        break;
                    } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                    } else if (errno == EINTR) {
                        continue;
                    } else {
                        pfds[i].fd = -1;
                        --open_fds;
                        break;
                    }
                }
            }
        }
    }

    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return Result<CommandOutput>::err("waitpid failed: " + errno_message(errno), errno);
        }
    }

    if (WIFEXITED(status)) {
        output.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        output.exit_code = 128 + WTERMSIG(status);
    } else {
        output.exit_code = -1;
    }

    return Result<CommandOutput>::ok(std::move(output));
}

Result<CommandOutput> run_git(std::vector<std::string> args, const std::filesystem::path& cwd,
                              const std::string* stdin_data) {
    // core.fsmonitor names a program that git starts to list changed files. In a partial clone, git
    // fetches missing objects, which can start ssh or any program named in the config; an empty
    // GIT_ALLOW_PROTOCOL forbids every transport and cannot be overridden by the config.
    args.insert(args.begin(), {"git", "-c", "core.fsmonitor=false", "--literal-pathspecs"});
    return run_subprocess(args, cwd, stdin_data, {"GIT_ALLOW_PROTOCOL=", "GIT_NO_LAZY_FETCH=1"});
}

}  // namespace sentinel
