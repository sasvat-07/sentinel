#include "sentinel/scanner/file_scanner.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <string>

#include "sentinel/scanner/file_discovery.hpp"

namespace sentinel {
namespace {

std::string errno_msg(int err) {
    char buf[128]{};
#if (_POSIX_C_SOURCE >= 200112L) && !defined(_GNU_SOURCE)
    return (::strerror_r(err, buf, sizeof(buf)) == 0) ? buf : ("errno " + std::to_string(err));
#else
    return ::strerror_r(err, buf, sizeof(buf));
#endif
}

// Closes the descriptor on every return path.
struct Fd {
    int value;
    ~Fd() {
        if (value >= 0) ::close(value);
    }
};

// Read until `out` is full or the file ends, starting at `offset`. Returns bytes in `out`, or -1.
ssize_t fill(int fd, std::string& out, std::size_t offset) {
    while (offset < out.size()) {
        const ssize_t n = ::read(fd, out.data() + offset, out.size() - offset);
        if (n == 0) break;
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        offset += static_cast<std::size_t>(n);
    }
    return static_cast<ssize_t>(offset);
}

}  // namespace

Result<bool> read_file_into(const std::filesystem::path& path, std::uint64_t max_bytes,
                            std::string& out) {
    out.clear();
    const Fd fd{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK)};
    if (fd.value < 0) return Result<bool>::err(errno_msg(errno), errno);
    struct stat st{};
    if (::fstat(fd.value, &st) != 0) return Result<bool>::err(errno_msg(errno), errno);
    // The file may have changed since discovery.
    const auto size = static_cast<std::uint64_t>(st.st_size);
    if (!S_ISREG(st.st_mode) || size > max_bytes) return Result<bool>::ok(false);

    // Look at the start first, so a large binary file is not read in full.
    std::size_t have = 0;
    for (const std::size_t want :
         {std::min<std::size_t>(size, kBinaryProbeBytes), static_cast<std::size_t>(size)}) {
        out.resize(want);
        const ssize_t got = fill(fd.value, out, have);
        if (got < 0) return Result<bool>::err(errno_msg(errno), errno);
        have = static_cast<std::size_t>(got);
        out.resize(have);
        if (buffer_looks_binary(out)) return Result<bool>::ok(false);
        if (have < want) break;  // shrank while reading
    }
    return Result<bool>::ok(true);
}

}  // namespace sentinel
