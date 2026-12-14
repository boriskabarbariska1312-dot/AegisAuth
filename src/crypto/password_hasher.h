#pragma once

#include <QByteArray>
#include <QByteArrayView>
#include <QString>
#include <sodium.h>

#include <array>

class PasswordHasher final
{
public:
    enum class PepperPolicy { RequireExisting, CreateIfMissing };

    PasswordHasher(const QString &directory, PepperPolicy policy);
    ~PasswordHasher();
    Q_DISABLE_COPY_MOVE(PasswordHasher)

    [[nodiscard]] QString hash(QByteArrayView password) const;
    [[nodiscard]] bool verify(QByteArrayView password, const QString &encodedHash) const;

private:
    using Digest = std::array<unsigned char, crypto_auth_hmacsha256_BYTES>;
    void prehash(QByteArrayView password, Digest &digest) const;

    QByteArray pepperPath_;
    std::array<unsigned char, crypto_generichash_BYTES> fingerprint_{};
};
