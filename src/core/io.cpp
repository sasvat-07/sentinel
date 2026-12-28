#include "sentinel/core/io.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <cerrno>
#include <system_error>

namespace sentinel {

std::string printable(std::string_view text) {
    static constexpr std::string_view kHex = "0123456789abcdef";
    std::string out;
    out.reserve(text.size());
    const auto escape = [&](unsigned char b) {
        out += "\\x";
        out += kHex[b >> 4U];
        out += kHex[b & 0x0FU];
    };
    for (std::size_t i = 0; i < text.size(); ++i) {
        const auto b = static_cast<unsigned char>(text[i]);
        const auto next = i + 1 < text.size() ? static_cast<unsigned char>(text[i + 1]) : 0U;
        if (b < 0x20 || b == 0x7F) {
            escape(b);
        } else if (b == 0xC2 && next >= 0x80 && next <= 0x9F) {
            // U+0080 to U+009F: some terminals treat these as control characters too.
            escape(b);
            escape(static_cast<unsigned char>(next));
            ++i;
        } else {
            out += text[i];
        }
    }
    return out;
}

Result<std::string> read_small_file(const std::filesystem::path& path, std::uint64_t max_bytes) {
    using R = Result<std::string>;
    // O_NONBLOCK keeps open() from waiting for the other end of a named pipe.
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return R::err(std::generic_category().message(errno), errno);
    struct Closer {
        int fd;
        ~Closer() { ::close(fd); }
    } const closer{fd};

    struct stat st{};
    if (::fstat(fd, &st) != 0) return R::err("unable to read file");
    // "--config /dev/null" is a common way to ask for no config.
    if (S_ISCHR(st.st_mode) && st.st_rdev == makedev(1, 3)) return R::ok({});
    if (!S_ISREG(st.st_mode)) return R::err("not a regular file");
    if (static_cast<std::uint64_t>(st.st_size) > max_bytes) return R::err("file is too large");
    std::string text(static_cast<std::size_t>(st.st_size), '\0');
    std::size_t done = 0;
    while (done < text.size()) {
        const ssize_t n = ::read(fd, text.data() + done, text.size() - done);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return R::err("unable to read file");
        if (n == 0) break;
        done += static_cast<std::size_t>(n);
    }
    text.resize(done);
    return R::ok(std::move(text));
}

}  // namespace sentinel
