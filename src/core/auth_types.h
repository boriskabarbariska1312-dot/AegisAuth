#pragma once

#include <QString>

#include <optional>
#include <stdexcept>

enum class Role { User, Admin };

struct UserProfile
{
    QString username;
    Role role;
    bool disabled;
    qint64 createdAt;
    std::optional<qint64> lastLoginAt;
    std::optional<qint64> lockedUntil;
};

struct UserFilter
{
    QString search;
    std::optional<Role> role;
    std::optional<bool> disabled;
};

struct LoginAttempt
{
    qint64 time;
    bool success;
    QString reason;
};

struct AuditEvent
{
    qint64 time;
    QString type;
    QString actor;
    QString target;
    QString description;
};

class AuthError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

class SessionExpired final : public AuthError
{
public:
    using AuthError::AuthError;
};
