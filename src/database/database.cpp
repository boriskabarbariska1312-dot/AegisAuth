#include "database/database.h"
#include "database/schema.h"
#include "security/private_directory.h"
#include "security/system_error.h"

#include <QDir>
#include <QFile>
#include <QSqlQuery>
#include <QUuid>
#include <QVariant>

#include <cerrno>
#include <fcntl.h>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace {
void prepareDatabaseFile(const QString &path)
{
    const auto name = QFile::encodeName(path);
    // SQLite получает уже закрытый для других пользователей файл.
    const int fd = ::open(name.constData(), O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    if (fd >= 0) {
        if (::close(fd) != 0) {
            throwSystemFailure("close нового файла базы данных");
        }
    } else if (errno != EEXIST) {
        throwSystemFailure("open нового файла базы данных");
    }

    struct stat info {};
    if (::lstat(name.constData(), &info) != 0)
        throwSystemFailure("lstat файла базы данных");
    if (!S_ISREG(info.st_mode)
        || info.st_uid != ::geteuid() || info.st_nlink != 1 || (info.st_mode & 07777) != 0600) {
        throw std::runtime_error("Проверьте владельца и права файла SQLite. Требуются права 0600.");
    }
}
}

Database::Database(const QString &directory)
    : Database(directory, "aegis.sqlite3", [](QSqlDatabase &db) { migrateSchema(db); })
{
}

Database::Database(const QString &directory, const QString &filename, void (*migrate)(QSqlDatabase &))
{
    if (!QSqlDatabase::isDriverAvailable(QStringLiteral("QSQLITE"))) {
        throw std::runtime_error("Не найден драйвер SQLite для Qt 6.");
    }
    ensurePrivateDirectory(directory);
    const QString path = QDir(directory).filePath(filename);
    prepareDatabaseFile(path);

    database_ = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), QUuid::createUuid().toString());
    try {
        database_.setDatabaseName(path);
        if (!database_.open()) {
            throw std::runtime_error("Не удалось открыть базу данных SQLite.");
        }

        migrate(database_);
    } catch (...) {
        close();
        throw;
    }
}

Database::~Database()
{
    close();
}

void Database::close()
{
    const QString name = database_.connectionName();
    database_.close();
    database_ = QSqlDatabase();
    QSqlDatabase::removeDatabase(name);
}

bool Database::hasUsers() const
{
    QSqlQuery query(database_);
    if (!query.exec(QStringLiteral("SELECT EXISTS(SELECT 1 FROM users)")) || !query.next()) {
        throw std::runtime_error("Не удалось проверить наличие учётных записей.");
    }
    return query.value(0).toBool();
}
