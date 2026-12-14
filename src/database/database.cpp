#include "database/database.h"
#include "database/schema.h"
#include "security/private_directory.h"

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
            throw std::runtime_error("Ошибка создания файла базы данных.");
        }
    } else if (errno != EEXIST) {
        throw std::runtime_error("Не удалось создать файл базы данных.");
    }

    struct stat info {};
    if (::lstat(name.constData(), &info) != 0 || !S_ISREG(info.st_mode)
        || info.st_uid != ::geteuid() || info.st_nlink != 1 || (info.st_mode & 07777) != 0600) {
        throw std::runtime_error("Проверьте владельца и права файла SQLite. Требуются права 0600.");
    }
}
}

Database::Database(const QString &directory)
{
    if (!QSqlDatabase::isDriverAvailable(QStringLiteral("QSQLITE"))) {
        throw std::runtime_error("Не найден драйвер SQLite для Qt 6.");
    }
    ensurePrivateDirectory(directory);
    const QString path = QDir(directory).filePath(QStringLiteral("aegis.sqlite3"));
    prepareDatabaseFile(path);

    database_ = QSqlDatabase::addDatabase(QStringLiteral("QSQLITE"), QUuid::createUuid().toString());
    try {
        database_.setDatabaseName(path);
        if (!database_.open()) {
            throw std::runtime_error("Не удалось открыть базу данных SQLite.");
        }

        QSqlQuery query(database_);
        if (!query.exec(QStringLiteral("PRAGMA foreign_keys = ON"))
            || !query.exec(QStringLiteral("PRAGMA foreign_keys")) || !query.next()
            || query.value(0).toInt() != 1) {
            throw std::runtime_error("Не удалось включить внешние ключи SQLite.");
        }
        query.finish();
        migrateSchema(database_);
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

void Database::insertUser(const QString &username, const QString &passwordHash)
{
    if (username.trimmed().isEmpty() || username.contains(QChar::Null)
        || passwordHash.isEmpty() || passwordHash.contains(QChar::Null)) {
        throw std::runtime_error("Некорректные данные учётной записи.");
    }

    QSqlQuery query(database_);
    if (!query.prepare(QStringLiteral(
            "INSERT INTO users (username, password_hash, role) VALUES (:name, :hash, 'user') "
            "ON CONFLICT(username) DO NOTHING"))) {
        throw std::runtime_error("Не удалось подготовить запись пользователя.");
    }
    query.bindValue(QStringLiteral(":name"), username);
    query.bindValue(QStringLiteral(":hash"), passwordHash);
    if (!query.exec()) {
        throw std::runtime_error("Не удалось записать учётную запись в базу данных.");
    }
    if (query.numRowsAffected() == 0) {
        throw std::runtime_error("Этот логин уже занят.");
    }
}
