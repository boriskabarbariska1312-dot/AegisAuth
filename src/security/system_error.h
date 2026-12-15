#pragma once

#include <cerrno>
#include <system_error>

// В сообщении только название операции и системная ошибка, без пути и данных файла.
inline std::string systemFailure(const char *operation, int code = errno)
{
    return std::string(operation) + " (errno=" + std::to_string(code) + ", "
        + std::error_code(code, std::generic_category()).message() + ")";
}

[[noreturn]] inline void throwSystemFailure(const char *operation, int code = errno)
{
    throw std::runtime_error(systemFailure(operation, code));
}
