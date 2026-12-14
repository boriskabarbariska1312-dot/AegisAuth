#include "core/app_storage.h"

#include <QCoreApplication>
#include <QDebug>
#include <QDir>
#include <QFile>
#include <QMap>
#include <QScopeGuard>
#include <QSqlQuery>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QUuid>
#include <QVariant>

#include <cstdlib>
#include <source_location>
#include <stdexcept>
#include <sys/stat.h>

namespace {
QString dataDir;
QString configDir;
QString databasePath;
QString pepperPath;

void check(bool passed, std::source_location location = std::source_location::current())
{
    if (!passed) {
        qCritical() << "Проверка не прошла в функции" << location.function_name()
                    << "на строке" << location.line();
        throw std::logic_error("Нарушено условие теста.");
    }
}

template<typename Operation>
void expectError(Operation operation,
                 std::source_location location = std::source_location::current())
{
    try {
        operation();
    } catch (const std::runtime_error &) {
        return;
    }
    check(false, location);
}

mode_t permissions(const QString &path)
{
    struct stat info {};
    check(::lstat(QFile::encodeName(path).constData(), &info) == 0);
    return info.st_mode & 07777;
}

QSqlDatabase connection()
{
    const auto names = QSqlDatabase::connectionNames();
    check(names.size() == 1);
    return QSqlDatabase::database(names.first(), false);
}

QVariant scalar(const QString &sql)
{
    QSqlQuery query(connection());
    check(query.exec(sql) && query.next());
    return query.value(0);
}

QString testHash()
{
    PasswordHasher hasher(configDir, PasswordHasher::PepperPolicy::CreateIfMissing);
    return hasher.hash(QUuid::createUuid().toRfc4122());
}

void createDatabase()
{
    check(!QFile::exists(databasePath));
    AppStorage storage;
    check(!storage.database.hasUsers());
    check(permissions(dataDir) == 0700 && permissions(databasePath) == 0600);
    check(permissions(configDir) == 0700 && permissions(pepperPath) == 0600);
    check(scalar("PRAGMA user_version").toInt() == 1);
    check(scalar("SELECT count(*) FROM sqlite_master WHERE type='table'").toInt() == 3);
    check(scalar("PRAGMA integrity_check").toString() == "ok");
}

void reopenDatabase()
{
    const QString username = QStringLiteral("Тест 'пользователь'");
    {
        Database database(dataDir);
        database.insertUser(username, testHash());
    }
    check(QSqlDatabase::connectionNames().isEmpty());
    Database reopened(dataDir);
    check(reopened.hasUsers());
    check(scalar("SELECT username FROM users").toString() == username);
    check(scalar("SELECT role FROM users").toString() == "user");
    check(scalar("SELECT is_disabled + failed_attempts FROM users").toInt() == 0);
    check(scalar("SELECT created_at FROM users").toLongLong() > 0);
}

void constraints()
{
    Database database(dataDir);
    database.insertUser("test", testHash());
    QSqlQuery query(connection());
    for (const auto *sql : {
             "UPDATE users SET username = '   '",
             "UPDATE users SET password_hash = NULL",
             "UPDATE users SET password_hash = 'invalid'",
             "UPDATE users SET role = 'root'",
             "UPDATE users SET failed_attempts = -1",
             "UPDATE users SET failed_attempts = 'many'",
             "UPDATE users SET is_disabled = 2",
             "UPDATE users SET locked_until = -1",
             "INSERT INTO login_attempts(username, success, reason) VALUES ('x', 2, 'event')",
             "INSERT INTO audit_log(event_type, description) VALUES ('', 'event')"}) {
        check(query.prepare(QString::fromLatin1(sql)));
        check(!query.exec());
    }
    check(scalar("SELECT role FROM users").toString() == "user");
}

void duplicateUsername()
{
    Database database(dataDir);
    const auto original = testHash();
    const auto replacement = testHash();
    database.insertUser("test", original);
    expectError([&] { database.insertUser("test", replacement); });
    check(scalar("SELECT count(*) FROM users").toInt() == 1);
    check(scalar("SELECT password_hash FROM users").toString() == original);
}

void foreignKeys()
{
    Database first(dataDir);
    Database second(dataDir);
    const auto names = QSqlDatabase::connectionNames();
    check(names.size() == 2);
    for (const auto &name : names) {
        QSqlQuery query(QSqlDatabase::database(name));
        check(query.exec("PRAGMA foreign_keys") && query.next() && query.value(0).toInt() == 1);
        check(!query.exec("INSERT INTO login_attempts(user_id, username, success, reason) "
                          "VALUES (42, 'unknown', 0, 'failure')"));
        check(!query.exec("INSERT INTO audit_log(actor_id, event_type, description) "
                          "VALUES (42, 'test', 'event')"));
        check(!query.exec("INSERT INTO audit_log(target_id, event_type, description) "
                          "VALUES (42, 'test', 'event')"));
    }
}

void history()
{
    Database database(dataDir);
    database.insertUser("test", testHash());
    QSqlQuery query(connection());
    check(query.exec("INSERT INTO login_attempts(user_id, username, success, reason) "
                     "SELECT id, username, 1, 'ok' FROM users"));
    check(query.exec("INSERT INTO audit_log(actor_id, target_id, event_type, description) "
                     "SELECT id, id, 'login', 'event' FROM users"));
    check(query.exec("DELETE FROM users"));
    check(!database.hasUsers());
    check(scalar("SELECT username FROM login_attempts WHERE user_id IS NULL").toString() == "test");
    check(scalar("SELECT event_type FROM audit_log WHERE actor_id IS NULL AND target_id IS NULL")
              .toString() == "login");
}

void openErrors()
{
    check(QDir().mkpath(databasePath));
    expectError([] { AppStorage storage; });
    check(QDir().rmdir(databasePath));
    QFile file(databasePath);
    check(file.open(QIODevice::WriteOnly | QIODevice::NewOnly));
    check(file.setPermissions(QFile::ReadOwner | QFile::WriteOwner));
    check(file.write("invalid SQLite") == 14);
    file.close();
    expectError([] { AppStorage storage; });
    check(!QFile::exists(pepperPath));
}

void rollback()
{
    {
        Database database(dataDir);
        QSqlQuery query(connection());
        check(query.exec("DROP TABLE users"));
        check(query.exec("PRAGMA user_version = 0"));
    }
    // При повторной миграции создание login_attempts завершится конфликтом.
    expectError([] { Database database(dataDir); });
    check(QSqlDatabase::connectionNames().isEmpty());
    {
        auto db = QSqlDatabase::addDatabase("QSQLITE", "inspection");
        db.setDatabaseName(databasePath);
        check(db.open());
        check(scalar("PRAGMA user_version").toInt() == 0);
        check(scalar("SELECT count(*) FROM sqlite_master WHERE name='users'").toInt() == 0);
        QSqlQuery query(db);
        check(query.exec("PRAGMA user_version = 99"));
    }
    QSqlDatabase::removeDatabase("inspection");
    expectError([] { AppStorage storage; });
    check(!QFile::exists(pepperPath));
}

void readWriteErrors()
{
    {
        Database database(dataDir);
        QSqlQuery query(connection());
        const auto hash = testHash();
        check(QFile::remove(pepperPath));
        check(query.exec("PRAGMA query_only = ON"));
        expectError([&] { database.insertUser("test", hash); });
        check(!database.hasUsers());
        check(query.exec("PRAGMA query_only = OFF"));
        check(query.exec("DROP TABLE users"));
        expectError([&] { (void)database.hasUsers(); });
    }
    expectError([] { AppStorage storage; });
    check(!QFile::exists(pepperPath));
}

QByteArray testPassword()
{
    QByteArray bytes = QUuid::createUuid().toRfc4122();
    bytes[2] = '\0';
    return bytes;
}

void passwords()
{
    AppStorage storage;
    const auto password = testPassword();
    const auto hash = storage.passwords.hash(password);
    check(hash.startsWith("$argon2id$v=19$m=65536,t=2,p=1$"));
    check(storage.passwords.verify(password, hash));
    check(!storage.passwords.verify(password + 'x', hash));
    check(!storage.passwords.verify(password, hash + QChar::Null + "extra"));
    check(!storage.passwords.verify(password, "invalid"));
    expectError([&] { (void)storage.passwords.hash({}); });

    // Независимо проверяем, что в Argon2id переданы именно байты HMAC.
    QFile file(pepperPath);
    check(file.open(QIODevice::ReadOnly | QIODevice::Unbuffered));
    unsigned char key[crypto_auth_hmacsha256_KEYBYTES]{};
    unsigned char digest[crypto_auth_hmacsha256_BYTES]{};
    const auto wipe = qScopeGuard([&] {
        sodium_memzero(key, sizeof(key));
        sodium_memzero(digest, sizeof(digest));
    });
    check(file.read(reinterpret_cast<char *>(key), sizeof(key)) == sizeof(key));
    check(crypto_auth_hmacsha256(digest,
                                 reinterpret_cast<const unsigned char *>(password.constData()),
                                 password.size(), key) == 0);
    check(crypto_pwhash_str_verify(hash.toLatin1().constData(),
                                  reinterpret_cast<const char *>(digest), sizeof(digest)) == 0);
}

void saltAndPepper()
{
    AppStorage storage;
    const auto password = testPassword();
    const auto first = storage.passwords.hash(password);
    const auto second = storage.passwords.hash(password);
    check(first != second);
    check(first.section('$', 4, 4) != second.section('$', 4, 4));
    check(storage.passwords.verify(password, second));
    PasswordHasher other(configDir + "/other", PasswordHasher::PepperPolicy::CreateIfMissing);
    check(!other.verify(password, first));
    check(QFile::remove(pepperPath));
    check(QFile::rename(configDir + "/other/pepper.key", pepperPath));
    expectError([&] { (void)storage.passwords.verify(password, first); });
}

void restart()
{
    const auto password = testPassword();
    {
        AppStorage storage;
        storage.database.insertUser("test", storage.passwords.hash(password));
    }
    AppStorage reopened;
    check(reopened.passwords.verify(password, scalar("SELECT password_hash FROM users").toString()));
}

void missingPepper()
{
    {
        AppStorage storage;
        const auto password = testPassword();
        const auto hash = storage.passwords.hash(password);
        storage.database.insertUser("test", hash);
        check(QFile::remove(pepperPath));
        expectError([&] { (void)storage.passwords.verify(password, hash); });
        expectError([&] { (void)storage.passwords.hash(password); });
    }
    expectError([] { AppStorage storage; });
    check(!QFile::exists(pepperPath));
    Database database(dataDir);
    check(database.hasUsers());
}

void damagedPepper()
{
    {
        AppStorage storage;
        storage.database.insertUser("test", storage.passwords.hash(testPassword()));
    }
    QFile file(pepperPath);
    check(file.open(QIODevice::ReadWrite));
    check(file.size() == 64);
    check(file.write(QByteArray(64, '\0')) == 64);
    file.close();
    expectError([] { AppStorage storage; });
    check(file.size() == 64);
    check(file.resize(12));
    expectError([] { AppStorage storage; });
    check(file.size() == 12);
}

void unsafePepper()
{
    {
        AppStorage storage;
    }
    check(::chmod(QFile::encodeName(pepperPath).constData(), 0000) == 0);
    expectError([] { AppStorage storage; });
    check(permissions(pepperPath) == 0000);
    check(::chmod(QFile::encodeName(pepperPath).constData(), 0644) == 0);
    expectError([] { AppStorage storage; });
    const auto original = pepperPath + ".original";
    check(QFile::rename(pepperPath, original));
    check(::chmod(QFile::encodeName(original).constData(), 0600) == 0);
    check(QFile::link(original, pepperPath));
    expectError([] { AppStorage storage; });
}
}

int main(int argc, char *argv[])
{
    QTemporaryDir sandbox;
    if (!sandbox.isValid()
        || !qputenv("XDG_DATA_HOME", QFile::encodeName(sandbox.filePath("data")))
        || !qputenv("XDG_CONFIG_HOME", QFile::encodeName(sandbox.filePath("config")))) {
        return EXIT_FAILURE;
    }
    QCoreApplication app(argc, argv);
    app.setApplicationName("AegisAuth");
    dataDir = sandbox.filePath("data/AegisAuth");
    configDir = sandbox.filePath("config/AegisAuth");
    databasePath = dataDir + "/aegis.sqlite3";
    pepperPath = configDir + "/pepper.key";

    const QMap<QString, void (*)()> cases{
        {"create", createDatabase}, {"reopen", reopenDatabase}, {"constraints", constraints},
        {"duplicate", duplicateUsername}, {"foreign_keys", foreignKeys}, {"history", history},
        {"open_errors", openErrors}, {"rollback", rollback}, {"io_errors", readWriteErrors},
        {"passwords", passwords}, {"salt_pepper", saltAndPepper}, {"restart", restart},
        {"missing_pepper", missingPepper}, {"damaged_pepper", damagedPepper},
        {"unsafe_pepper", unsafePepper}
    };
    try {
        check(QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation) == dataDir);
        check(QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation) == configDir);
        const auto run = cases.value(app.arguments().value(1));
        check(run != nullptr);
        run();
        check(QSqlDatabase::connectionNames().isEmpty());
        return EXIT_SUCCESS;
    } catch (const std::exception &error) {
        qCritical() << error.what();
        return EXIT_FAILURE;
    }
}
