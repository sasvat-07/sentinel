#include "sentinel/scanner/file_scanner.hpp"

#include <cerrno>
#include <cstring>
#include <fstream>
#include <string>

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

}  // namespace

Result<bool> read_file_into(const std::filesystem::path& path, std::uint64_t max_bytes,
                            std::string& out) {
    out.clear();
    errno = 0;
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) {
        const int err = errno;
        return Result<bool>::err(err != 0 ? errno_msg(err) : "unable to open file", err);
    }

    const std::streampos end_pos = in.tellg();
    if (end_pos < 0) {
        return Result<bool>::err("unable to determine file size");
    }
    const auto file_size = static_cast<std::uint64_t>(end_pos);
    if (file_size > max_bytes) {
        return Result<bool>::ok(false);
    }

    in.seekg(0, std::ios::beg);
    out.resize(static_cast<std::size_t>(file_size));
    if (file_size > 0) {
        in.read(out.data(), static_cast<std::streamsize>(file_size));
        const auto got = static_cast<std::size_t>(in.gcount());
        if (in.bad()) {
            return Result<bool>::err("read error while reading file");
        }
        out.resize(got);
    }
    return Result<bool>::ok(true);
}

}  // namespace sentinel
