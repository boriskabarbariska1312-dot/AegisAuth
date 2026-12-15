#pragma once

#include <QString>

class PasswordHasher;

namespace AuthPolicy {
constexpr int failureLimit = 5;
constexpr int lockSeconds = 60;
constexpr int globalLimit = 20;
constexpr int windowSeconds = 60;

bool validUsername(const QString &username);
QString hashPassword(const PasswordHasher &hasher, const QString &password);
bool checkPassword(const PasswordHasher &hasher, const QString &password, const QString &encodedHash);
bool validPassword(const QString &password);
}
