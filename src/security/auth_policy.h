#pragma once

#include <QString>

namespace AuthPolicy {
constexpr int failureLimit = 5;
constexpr int lockSeconds = 60;
constexpr int globalLimit = 20;
constexpr int windowSeconds = 60;

bool validUsername(const QString &username);
bool validPassword(const QString &password);
}
