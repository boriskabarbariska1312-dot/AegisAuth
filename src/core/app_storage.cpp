#include "core/app_storage.h"
#include "security/private_directory.h"

#include <QDir>
#include <QStandardPaths>

#include <stdexcept>

namespace {
QString dataDirectory()
{
    return QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
}
}

StorageLock::StorageLock()
    : lock_(QDir(dataDirectory()).filePath(QStringLiteral("aegis.lock")))
{
    ensurePrivateDirectory(dataDirectory());
    lock_.setStaleLockTime(0);
    if (!lock_.tryLock(0)) {
        if (lock_.error() == QLockFile::LockFailedError) {
            throw std::runtime_error("Хранилище AegisAuth уже открыто в другом экземпляре приложения.");
        }
        throw std::runtime_error("Не удалось заблокировать каталог данных AegisAuth.");
    }
}

AppStorage::AppStorage()
    : database(dataDirectory()),
      passwords(QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation),
                database.hasUsers() ? PasswordHasher::PepperPolicy::RequireExisting
                                    : PasswordHasher::PepperPolicy::CreateIfMissing)
{
}
