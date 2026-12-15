#include "server/cloud/recovery.h"
#include "database/server_store.h"
#include "security/private_directory.h"
#include "security/system_error.h"

#include <QFile>
#include <QFileInfo>
#include <QScopeGuard>
#include <array>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

bool storageFileExists(const QString &path)
{
    struct stat info {};
    if (::lstat(QFile::encodeName(path).constData(), &info) == 0) {
        if (!S_ISREG(info.st_mode) || info.st_uid != ::geteuid() || (info.st_mode & 07777) != 0600)
            throw std::runtime_error("Недопустимый тип, владелец или права файла хранилища.");
        return true;
    }
    if (errno != ENOENT)
        throwSystemFailure("lstat файла хранилища");
    return false;
}

namespace {
void syncBackupDirectory(const QString &path)
{
    const int fd = ::open(QFile::encodeName(path).constData(), O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        throwSystemFailure("open каталога копии");
    const auto close = qScopeGuard([fd] { ::close(fd); });
    if (::fsync(fd) != 0)
        throwSystemFailure("fsync каталога копии");
}

// База и ключ остаются в своих XDG-каталогах. Повтор после сбоя может
// использовать только побайтно совпадающую копию. Перезапись запрещена.
void backup(const QString &path)
{
    const QFileInfo file(path);
    const auto directory = file.absolutePath() + "/first-init-backup";
    ensurePrivateDirectory(directory);
    const auto destination = QFile::encodeName(directory + "/" + file.fileName());
    const int source = ::open(QFile::encodeName(path).constData(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (source < 0)
        throwSystemFailure("open источника копии");
    const auto closeSource = qScopeGuard([source] { ::close(source); });
    int copy = ::open(destination.constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    const bool created = copy >= 0;
    if (!created && errno == EEXIST)
        copy = ::open(destination.constData(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (copy < 0)
        throwSystemFailure("open резервной копии");
    const auto closeCopy = qScopeGuard([copy] { ::close(copy); });
    struct stat info {};
    if (::fstat(copy, &info) != 0)
        throwSystemFailure("fstat резервной копии");
    if (!S_ISREG(info.st_mode) || info.st_uid != ::geteuid() || info.st_nlink != 1
        || (info.st_mode & 07777) != 0600)
        throw std::runtime_error("Неверные параметры резервной копии.");
    std::array<char, 8192> bytes{}, saved{};
    const auto wipe = qScopeGuard([&] {
        sodium_memzero(bytes.data(), bytes.size());
        sodium_memzero(saved.data(), saved.size());
    });
    for (;;) {
        const auto n = ::read(source, bytes.data(), bytes.size());
        if (n < 0)
            throwSystemFailure("read исходного файла");
        if (created && !n)
            break;
        if (created) {
            const auto count = ::write(copy, bytes.data(), n);
            if (count != n)
                throwSystemFailure("write резервной копии", count < 0 ? errno : EIO);
        } else {
            const auto count = ::read(copy, saved.data(), saved.size());
            if (count < 0)
                throwSystemFailure("read резервной копии");
            if (count != n || sodium_memcmp(bytes.data(), saved.data(), n) != 0)
                throw std::runtime_error("Существующая резервная копия отличается. Операция остановлена.");
        }
        if (!n)
            break;
    }
    if (::fsync(copy) != 0)
        throwSystemFailure("fsync резервной копии");
    syncBackupDirectory(directory);
    syncBackupDirectory(file.absolutePath());
}
}

void prepareEmptyRecovery(const QString &database, const QString &pepper)
{
    // Вызывается под StorageLock до открытия ServerStore и создания Pepper.
    if (!storageFileExists(database)
        || QFileInfo(QFileInfo(pepper).absolutePath()).isSymLink())
        throw std::runtime_error("Для восстановления нужна исходная серверная база и обычный каталог конфигурации.");
    struct stat info {};
    if (::lstat(QFile::encodeName(database).constData(), &info) != 0)
        throwSystemFailure("lstat SQLite");
    if (info.st_nlink != 1 || storageFileExists(database + "-wal")
        || storageFileExists(database + "-shm") || storageFileExists(database + "-journal"))
        throw std::runtime_error("Для восстановления нужна закрытая SQLite без дополнительных файлов или ссылок.");
    ServerStore::checkEmptyInitialization(database);
    backup(database);
    if (storageFileExists(pepper))
        backup(pepper);
    qInfo("Пустая схема проверена. Резервирование завершено.");
}
