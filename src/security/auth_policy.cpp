#include "security/auth_policy.h"

#include "crypto/password_hasher.h"

#include <QRegularExpression>
#include <QScopeGuard>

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

QString AuthPolicy::hashPassword(const PasswordHasher &hasher, const QString &password)
{
    auto bytes = password.toUtf8();
    const auto wipe = qScopeGuard([&] { sodium_memzero(bytes.data(), bytes.size()); });
    return hasher.hash(bytes);
}

bool AuthPolicy::checkPassword(const PasswordHasher &hasher, const QString &password, const QString &encodedHash)
{
    const bool valid = AuthPolicy::validPassword(password);
    auto bytes = valid ? password.toUtf8() : QByteArray(16, '\0');
    const auto wipe = qScopeGuard([&] { sodium_memzero(bytes.data(), bytes.size()); });
    if (encodedHash.isEmpty() || !valid) {
        // Для отказа без проверки реального хеша сохраняем стоимость HMAC и Argon2id.
        (void)hasher.hash(bytes);
        return false;
    }
    return hasher.verify(bytes, encodedHash);
}
