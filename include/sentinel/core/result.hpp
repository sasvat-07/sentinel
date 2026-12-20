#pragma once

#include <string>
#include <utility>
#include <variant>

namespace sentinel {

struct Error {
    std::string message;
    int code = 0;
};

template <typename T>
class Result {
   public:
    static Result ok(T value) { return Result(std::move(value)); }
    static Result err(std::string message, int code = 0) {
        return Result(Error{std::move(message), code});
    }
    static Result err(Error error) { return Result(std::move(error)); }

    bool has_value() const { return std::holds_alternative<T>(storage_); }
    explicit operator bool() const { return has_value(); }

    T& value() & { return std::get<T>(storage_); }
    const T& value() const& { return std::get<T>(storage_); }
    T&& value() && { return std::get<T>(std::move(storage_)); }

    const Error& error() const& { return std::get<Error>(storage_); }

   private:
    explicit Result(T value) : storage_(std::move(value)) {}
    explicit Result(Error error) : storage_(std::move(error)) {}

    std::variant<T, Error> storage_;
};

template <>
class Result<void> {
   public:
    static Result ok() { return Result(true, {}); }
    static Result err(std::string message, int code = 0) {
        return Result(false, Error{std::move(message), code});
    }
    static Result err(Error error) { return Result(false, std::move(error)); }

    bool has_value() const { return ok_; }
    explicit operator bool() const { return ok_; }
    const Error& error() const& { return error_; }

   private:
    Result(bool ok, Error error) : ok_(ok), error_(std::move(error)) {}

    bool ok_ = false;
    Error error_;
};

}  // namespace sentinel
