#include "crypto/password_hasher.h"
#include "security/private_directory.h"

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

bool createPepper(const char *path, PepperFile &file)
{
    randombytes_buf(file.data(), keySize);
    checksum(file, file.data() + keySize);

    QByteArray temporary = QByteArray(path) + ".XXXXXX";
    const int fd = ::mkostemp(temporary.data(), O_CLOEXEC);
    if (fd < 0) {
        throw std::runtime_error("Не удалось создать временный файл Pepper.");
    }
    auto cleanup = qScopeGuard([&] { ::unlink(temporary.constData()); });
    const auto closeFile = qScopeGuard([fd] { ::close(fd); });
    if (::fchmod(fd, 0600) != 0 || ::write(fd, file.data(), file.size()) != ssize_t(file.size())
        || ::fsync(fd) != 0) {
        throw std::runtime_error("Не удалось сохранить Pepper. Проверьте каталог конфигурации.");
    }

    // Имя pepper.key становится доступным только после записи всех байтов.
    const auto parent = temporary.left(temporary.lastIndexOf('/'));
    const int dir = ::open(parent.constData(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0) {
        throw std::runtime_error("Не удалось открыть каталог Pepper.");
    }
    const auto closeDirectory = qScopeGuard([dir] { ::close(dir); });
    if (::renameat2(AT_FDCWD, temporary.constData(), AT_FDCWD, path, RENAME_NOREPLACE) != 0) {
        if (errno == EEXIST) {
            return false;
        }
        throw std::runtime_error("Не удалось атомарно сохранить Pepper.");
    }
    cleanup.dismiss();
    if (::fsync(dir) != 0) {
        throw std::runtime_error("Не удалось синхронизировать каталог Pepper.");
    }
    return true;
}

void loadPepper(const char *path, PasswordHasher::PepperPolicy policy, PepperFile &file)
{
    const int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        if (errno == ENOENT && policy == PasswordHasher::PepperPolicy::CreateIfMissing) {
            if (!createPepper(path, file)) {
                // Конкурирующий процесс опубликовал ключ раньше. Проверяем его как при запуске.
                loadPepper(path, PasswordHasher::PepperPolicy::RequireExisting, file);
            }
            return;
        }
        throw std::runtime_error("Pepper отсутствует или недоступен. Восстановите исходный ключ.");
    }
    const auto closeFile = qScopeGuard([fd] { ::close(fd); });
    struct stat info {};
    if (::fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != ::geteuid()
        || info.st_nlink != 1 || (info.st_mode & 07777) != 0600) {
        throw std::runtime_error("Проверьте владельца и права файла Pepper. Требуются права 0600.");
    }
    if (info.st_size != off_t(file.size())
        || ::read(fd, file.data(), file.size()) != ssize_t(file.size())) {
        throw std::runtime_error("Файл Pepper повреждён или недоступен для чтения.");
    }
    std::array<unsigned char, crypto_generichash_BYTES> expected{};
    const auto wipe = qScopeGuard([&] { sodium_memzero(expected.data(), expected.size()); });
    checksum(file, expected.data());
    if (sodium_memcmp(expected.data(), file.data() + keySize, expected.size()) != 0) {
        throw std::runtime_error("Файл Pepper повреждён. Восстановите исходный ключ.");
    }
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
