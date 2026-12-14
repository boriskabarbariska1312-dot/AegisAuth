#include "security/auth_policy.h"

#include <QRegularExpression>

bool AuthPolicy::validUsername(const QString &username)
{
    static const QRegularExpression pattern(QStringLiteral(R"(\A[A-Za-z0-9_.-]{3,32}\z)"));
    return username.size() <= 32 && pattern.match(username).hasMatch();
}

bool AuthPolicy::validPassword(const QString &password)
{
    if (password.size() > 256 || !password.isValidUtf16()) {
        return false;
    }
    // Суррогатная пара UTF-16 представляет одну кодовую точку Unicode.
    int length = 0;
    for (const QChar unit : password) {
        if (!unit.isLowSurrogate()) {
            ++length;
        }
    }
    return length >= 15 && length <= 128;
}
