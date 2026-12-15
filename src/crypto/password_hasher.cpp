#include "crypto/password_hasher.h"
#include "security/private_directory.h"
#include "security/system_error.h"

#include <QDir>
#include <QFile>
#include <QScopeGuard>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace {
constexpr auto keySize = crypto_auth_hmacsha256_KEYBYTES;
static_assert(keySize == 32);
using PepperFile = std::array<unsigned char, keySize + crypto_generichash_BYTES>;

void checksum(const PepperFile &file, unsigned char *output)
{
    if (crypto_generichash(output, crypto_generichash_BYTES, file.data(), keySize, nullptr, 0) != 0) {
        throw std::runtime_error("Не удалось вычислить контрольную сумму Pepper.");
    }
}

void syncDirectory(const char *path)
{
    const QByteArray name(path);
    const auto parent = name.left(name.lastIndexOf('/'));
    const int dir = ::open(parent.constData(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0)
        throwSystemFailure("open каталога Pepper");
    const auto closeDirectory = qScopeGuard([dir] { ::close(dir); });
    if (::fsync(dir) != 0)
        throwSystemFailure("fsync каталога Pepper");
}

void createPepper(const char *path, PepperFile &file)
{
    randombytes_buf(file.data(), keySize);
    checksum(file, file.data() + keySize);

    QByteArray temporary = QByteArray(path) + ".pending.XXXXXX";
    const int fd = ::mkostemp(temporary.data(), O_CLOEXEC);
    if (fd < 0)
        throwSystemFailure("mkostemp для Pepper");
    auto cleanup = qScopeGuard([&] {
        if (::unlink(temporary.constData()) != 0 && errno != ENOENT)
            qWarning("%s", systemFailure("unlink временного Pepper").c_str());
    });
    const auto closeFile = qScopeGuard([fd] { ::close(fd); });
    if (::fchmod(fd, 0600) != 0)
        throwSystemFailure("fchmod Pepper");
    const auto written = ::write(fd, file.data(), file.size());
    if (written != ssize_t(file.size()))
        throwSystemFailure("write Pepper", written < 0 ? errno : EIO);
    if (::fsync(fd) != 0)
        throwSystemFailure("fsync Pepper");

    if (::renameat2(AT_FDCWD, temporary.constData(), AT_FDCWD, path, RENAME_NOREPLACE) != 0) {
        const int error = errno;
        if (error == EEXIST)
            return;
        if (error != ENOSYS && error != EINVAL && error != EOPNOTSUPP)
            throwSystemFailure("renameat2(RENAME_NOREPLACE) Pepper", error);
        qWarning("%s. Пробуем linkat.", systemFailure("renameat2(RENAME_NOREPLACE) Pepper", error).c_str());
        // linkat тоже не заменяет существующее имя. Оба имени в одном каталоге.
        if (::linkat(AT_FDCWD, temporary.constData(), AT_FDCWD, path, 0) != 0) {
            if (errno == EEXIST)
                return;
            throwSystemFailure("linkat Pepper");
        }
        cleanup.dismiss();
        syncDirectory(path);
        // Читатель мог уже убрать второе имя того же inode.
        if (::unlink(temporary.constData()) != 0 && errno != ENOENT)
            throwSystemFailure("unlink временного Pepper");
    } else {
        cleanup.dismiss();
    }
    syncDirectory(path);
}

// При сбое между linkat и unlink второе имя допустимо только на время
// завершения публикации. Не удаляем посторонние ссылки или другие ключи.
void finishPublication(const char *path, int fd, const struct stat &original)
{
    const auto directory = QFileInfo(QFile::decodeName(path)).dir();
    const auto candidates = directory.entryList({"pepper.key.pending.??????"}, QDir::Files | QDir::NoSymLinks);
    for (const auto &entry : candidates) {
        const auto name = QFile::encodeName(directory.filePath(entry));
        struct stat temp {};
        if (::lstat(name.constData(), &temp) != 0) {
            if (errno == ENOENT)
                continue;
            throwSystemFailure("lstat временного Pepper");
        }
        if (temp.st_dev == original.st_dev && temp.st_ino == original.st_ino && temp.st_nlink == 2) {
            if (::unlink(name.constData()) != 0 && errno != ENOENT)
                throwSystemFailure("unlink второго имени Pepper");
            break;
        }
    }
    struct stat current {};
    if (::fstat(fd, &current) != 0)
        throwSystemFailure("fstat Pepper после публикации");
    if (current.st_nlink != 1)
        throw std::runtime_error("Обнаружена посторонняя жёсткая ссылка на Pepper.");
    syncDirectory(path);
}

void loadPepper(const char *path, PasswordHasher::PepperPolicy policy, PepperFile &file)
{
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        if (errno == ENOENT && policy == PasswordHasher::PepperPolicy::CreateIfMissing) {
            createPepper(path, file);
            // Проверяем опубликованный файл, в том числе если выиграл другой процесс.
            loadPepper(path, PasswordHasher::PepperPolicy::RequireExisting, file);
            return;
        }
        throwSystemFailure("open Pepper. Восстановите исходный ключ");
    }
    const auto closeFile = qScopeGuard([fd] { ::close(fd); });
    struct stat info {};
    if (::fstat(fd, &info) != 0)
        throwSystemFailure("fstat Pepper");
    if (!S_ISREG(info.st_mode) || info.st_uid != ::geteuid()
        || (info.st_nlink != 1 && info.st_nlink != 2) || (info.st_mode & 07777) != 0600) {
        throw std::runtime_error("Проверьте владельца и права файла Pepper. Требуются права 0600.");
    }
    if (info.st_size != off_t(file.size()))
        throw std::runtime_error("Неверный размер файла Pepper.");
    const auto bytes = ::read(fd, file.data(), file.size());
    if (bytes != ssize_t(file.size()))
        throwSystemFailure("read Pepper", bytes < 0 ? errno : EIO);
    std::array<unsigned char, crypto_generichash_BYTES> expected{};
    const auto wipe = qScopeGuard([&] { sodium_memzero(expected.data(), expected.size()); });
    checksum(file, expected.data());
    if (sodium_memcmp(expected.data(), file.data() + keySize, expected.size()) != 0) {
        throw std::runtime_error("Файл Pepper повреждён. Восстановите исходный ключ.");
    }
    if (info.st_nlink == 2)
        finishPublication(path, fd, info);
}
}

PasswordHasher::PasswordHasher(const QString &directory, PepperPolicy policy)
{
    if (sodium_init() < 0) {
        throw std::runtime_error("Не удалось инициализировать Libsodium.");
    }
    ensurePrivateDirectory(directory);
    pepperPath_ = QFile::encodeName(QDir(directory).filePath(QStringLiteral("pepper.key")));
    PepperFile file{};
    const auto wipe = qScopeGuard([&] { sodium_memzero(file.data(), file.size()); });
    loadPepper(pepperPath_.constData(), policy, file);
    std::copy_n(file.begin() + keySize, fingerprint_.size(), fingerprint_.begin());
}

PasswordHasher::~PasswordHasher()
{
    sodium_memzero(fingerprint_.data(), fingerprint_.size());
}

void PasswordHasher::prehash(QByteArrayView password, Digest &digest) const
{
    if (password.isEmpty()) {
        throw std::runtime_error("Пароль не должен быть пустым.");
    }
    // При потере или замене ключа после запуска прекращаем операции с паролями.
    PepperFile file{};
    const auto wipe = qScopeGuard([&] { sodium_memzero(file.data(), file.size()); });
    loadPepper(pepperPath_.constData(), PepperPolicy::RequireExisting, file);
    if (sodium_memcmp(fingerprint_.data(), file.data() + keySize, fingerprint_.size()) != 0) {
        throw std::runtime_error("Pepper изменился после запуска. Восстановите исходный ключ.");
    }
    const auto *bytes = reinterpret_cast<const unsigned char *>(password.data());
    if (crypto_auth_hmacsha256(digest.data(), bytes, password.size(), file.data()) != 0) {
        throw std::runtime_error("Ошибка предварительной обработки пароля.");
    }
}

QString PasswordHasher::hash(QByteArrayView password) const
{
    Digest digest{};
    char encoded[crypto_pwhash_STRBYTES]{};
    const auto wipe = qScopeGuard([&] {
        sodium_memzero(digest.data(), digest.size());
        sodium_memzero(encoded, sizeof(encoded));
    });
    prehash(password, digest);
    if (crypto_pwhash_str_alg(encoded, reinterpret_cast<const char *>(digest.data()), digest.size(),
                              crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE,
                              crypto_pwhash_ALG_ARGON2ID13) != 0) {
        throw std::runtime_error("Не удалось вычислить хеш пароля.");
    }
    return QString::fromLatin1(encoded);
}

bool PasswordHasher::verify(QByteArrayView password, const QString &encodedHash) const
{
    // Не разрешаем строке из БД задавать произвольный расход памяти и процессорного времени.
    static const QString prefix = QStringLiteral("$argon2id$v=19$m=%1,t=%2,p=1$")
                                      .arg(crypto_pwhash_MEMLIMIT_INTERACTIVE / 1024)
                                      .arg(crypto_pwhash_OPSLIMIT_INTERACTIVE);
    if (password.isEmpty() || encodedHash.size() >= crypto_pwhash_STRBYTES
        || !encodedHash.startsWith(prefix)
        || encodedHash.contains(QChar::Null)) {
        return false;
    }
    auto encoded = encodedHash.toLatin1();
    Digest digest{};
    const auto wipe = qScopeGuard([&] {
        sodium_memzero(digest.data(), digest.size());
        sodium_memzero(encoded.data(), encoded.size());
    });
    prehash(password, digest);
    return crypto_pwhash_str_verify(encoded.constData(),
                                    reinterpret_cast<const char *>(digest.data()), digest.size()) == 0;
}
