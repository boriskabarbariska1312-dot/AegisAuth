#include "core/app_storage.h"
#include "database/auth_transaction.h"
#include "test_support.h"

#include <QDateTime>
#include <QDir>
#include <QMap>
#include <QScopeGuard>
#include <QUuid>

#include <array>
#include <barrier>
#include <cerrno>
#include <unistd.h>
#include <sys/wait.h>
#include <csignal>
#include <cstdlib>
#include <future>
#include <memory>
#include <sys/resource.h>
#include <sys/stat.h>

namespace {
int renameError = 0;
int linkError = 0;
bool stopAfterLink = false;
}

extern "C" int __real_renameat2(int, const char *, int, const char *, unsigned);
extern "C" int __real_linkat(int, const char *, int, const char *, int);

extern "C" int __wrap_renameat2(int from, const char *source, int to, const char *dest, unsigned flags)
{
    if (renameError) {
        errno = renameError;
        return -1;
    }
    return __real_renameat2(from, source, to, dest, flags);
}

extern "C" int __wrap_linkat(int from, const char *source, int to, const char *dest, int flags)
{
    if (linkError) {
        errno = linkError;
        return -1;
    }
    const int result = __real_linkat(from, source, to, dest, flags);
    if (result == 0 && stopAfterLink)
        ::_exit(88);
    return result;
}

using namespace TestSupport;

namespace {
QString dataDir;
QString configDir;
QString databasePath;
QString pepperPath;

mode_t permissions(const QString &path)
{
    struct stat info {};
    check(::lstat(QFile::encodeName(path).constData(), &info) == 0);
    return info.st_mode & 07777;
}

QString testHash()
{
    PasswordHasher hasher(configDir, PasswordHasher::PepperPolicy::CreateIfMissing);
    return hasher.hash(QUuid::createUuid().toRfc4122());
}

void insertUser(Database &database, const QString &username, const QString &hash)
{
    AuthTransaction tx(database);
    tx.insertUser(username, hash, QDateTime::currentSecsSinceEpoch());
    tx.commit();
}

void createDatabase()
{
    check(!QFile::exists(databasePath));
    AppStorage storage;
    check(!storage.database.hasUsers());
    check(permissions(dataDir) == 0700 && permissions(databasePath) == 0600);
    check(permissions(configDir) == 0700 && permissions(pepperPath) == 0600);
    check(scalar("PRAGMA user_version").toInt() == 4);
    check(scalar("SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").toInt() == 3);
    check(scalar("PRAGMA integrity_check").toString() == "ok");
}

void reopenDatabase()
{
    const QString username = QStringLiteral("Тест 'пользователь'");
    {
        Database database(dataDir);
        insertUser(database, username, testHash());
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
    insertUser(database, "test", testHash());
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
    insertUser(database, "test", original);
    expectError([&] { insertUser(database, "test", replacement); });
    check(scalar("SELECT count(*) FROM users").toInt() == 1);
    check(scalar("SELECT password_hash FROM users").toString() == original);
}

void asciiUniqueness()
{
    Database database(dataDir);
    insertUser(database, "Alice_1", testHash());
    QSqlQuery query(connection());
    check(query.exec("INSERT INTO users(username,password_hash) "
                     "SELECT 'other',password_hash FROM users"));
    check(!query.exec("INSERT INTO users(username,password_hash) "
                      "SELECT 'ALICE_1',password_hash FROM users WHERE username='other'"));
    check(!query.exec("UPDATE users SET username='aLiCe_1' WHERE username='other'"));
    check(scalar("SELECT username FROM users WHERE username='alice_1'").toString() == "Alice_1");
    check(scalar("SELECT count(*) FROM users").toInt() == 2);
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
    insertUser(database, "test", testHash());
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
        expectError([&] { insertUser(database, "test", hash); });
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
        insertUser(storage.database, "test", storage.passwords.hash(password));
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
        insertUser(storage.database, "test", hash);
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
        insertUser(storage.database, "test", storage.passwords.hash(testPassword()));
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

void interruptedPepper()
{
    // Ограничиваем размер файла в этом тестовом процессе до половины записи.
    struct rlimit original {};
    check(::getrlimit(RLIMIT_FSIZE, &original) == 0);
    const auto handler = std::signal(SIGXFSZ, SIG_IGN);
    check(handler != SIG_ERR);
    const struct rlimit limited {32, original.rlim_max};
    check(::setrlimit(RLIMIT_FSIZE, &limited) == 0);
    expectError([] {
        PasswordHasher hasher(configDir, PasswordHasher::PepperPolicy::CreateIfMissing);
    });
    check(::setrlimit(RLIMIT_FSIZE, &original) == 0);
    check(std::signal(SIGXFSZ, handler) != SIG_ERR);
    check(!QFile::exists(pepperPath));
    check(QDir(configDir).isEmpty());
    const auto password = testPassword();
    AppStorage storage;
    check(storage.passwords.verify(password, storage.passwords.hash(password)));
}

void concurrentPepper()
{
    constexpr int count = 4;
    std::barrier start(count);
    std::array<std::future<std::unique_ptr<PasswordHasher>>, count> tasks;
    for (auto &task : tasks) {
        task = std::async(std::launch::async, [&] {
            start.arrive_and_wait();
            return std::make_unique<PasswordHasher>(
                configDir, PasswordHasher::PepperPolicy::CreateIfMissing);
        });
    }
    std::array<std::unique_ptr<PasswordHasher>, count> hashers;
    for (int i = 0; i < count; ++i) {
        hashers[i] = tasks[i].get();
    }
    const auto password = testPassword();
    const auto hash = hashers.front()->hash(password);
    for (const auto &hasher : hashers) {
        check(hasher->verify(password, hash));
    }
    check(permissions(pepperPath) == 0600);
    check(QDir(configDir).entryList(QDir::Files) == QStringList{"pepper.key"});
    struct stat before {}, after {};
    check(::stat(QFile::encodeName(pepperPath).constData(), &before) == 0);
    PasswordHasher reopened(configDir, PasswordHasher::PepperPolicy::CreateIfMissing);
    check(reopened.verify(password, hash));
    check(::stat(QFile::encodeName(pepperPath).constData(), &after) == 0);
    check(before.st_ino == after.st_ino && after.st_size == 64);
}

void linkPepper()
{
    renameError = EOPNOTSUPP;
    const auto hash = testHash();
    check(!hash.isEmpty() && permissions(pepperPath) == 0600);
    const auto name = QFile::encodeName(pepperPath);
    const auto other = name + ".unrelated";
    check(::link(name.constData(), other.constData()) == 0);
    expectError([] { testHash(); });
    check(QFile::exists(other));
    check(::unlink(other.constData()) == 0);
    // Похожее имя другого inode не должно быть затронуто при чтении ключа.
    QFile unrelated(pepperPath + ".pending.123456");
    check(unrelated.open(QIODevice::NewOnly | QIODevice::WriteOnly));
    unrelated.close();
    check(!testHash().isEmpty() && unrelated.exists());
}

void linkCrash()
{
    const auto child = ::fork();
    check(child >= 0);
    if (!child) {
        renameError = ENOSYS;
        stopAfterLink = true;
        testHash();
        ::_exit(1);
    }
    int status = 0;
    check(::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 88);
    const auto path = QFile::encodeName(pepperPath);
    struct stat before {}, after {};
    check(::lstat(path.constData(), &before) == 0 && before.st_nlink == 2);
    PasswordHasher reopened(configDir, PasswordHasher::PepperPolicy::RequireExisting);
    check(::lstat(path.constData(), &after) == 0 && after.st_nlink == 1 && before.st_ino == after.st_ino);
    check(QDir(configDir).entryList(QDir::Files) == QStringList{"pepper.key"});
    const auto password = testPassword();
    check(reopened.verify(password, reopened.hash(password)));
}

void linkErrors()
{
    for (const auto error : {EACCES, EIO, EOPNOTSUPP}) {
        renameError = error;
        linkError = EOPNOTSUPP;
        try {
            testHash();
            check(false);
        } catch (const std::runtime_error &e) {
            const QByteArray message(e.what());
            check(message.contains(error == EOPNOTSUPP ? "linkat" : "renameat2"));
            check(message.contains("errno=" + QByteArray::number(error) + ", "));
        }
        check(!QFile::exists(pepperPath) && QDir(configDir).isEmpty());
    }
}

void linkConcurrent()
{
    renameError = EINVAL;
    concurrentPepper();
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
    QCoreApplication app(argc, argv);
    QTemporaryDir sandbox;
    const QMap<QString, void (*)()> cases{
        {"create", createDatabase}, {"reopen", reopenDatabase}, {"constraints", constraints},
        {"duplicate", duplicateUsername}, {"foreign_keys", foreignKeys}, {"history", history},
        {"open_errors", openErrors}, {"rollback", rollback}, {"io_errors", readWriteErrors},
        {"passwords", passwords}, {"salt_pepper", saltAndPepper}, {"restart", restart},
        {"missing_pepper", missingPepper}, {"damaged_pepper", damagedPepper},
        {"unsafe_pepper", unsafePepper}, {"ascii_unique", asciiUniqueness},
        {"interrupted_pepper", interruptedPepper}, {"concurrent_pepper", concurrentPepper},
        {"link_pepper", linkPepper}, {"link_crash", linkCrash}, {"link_errors", linkErrors},
        {"link_concurrent", linkConcurrent}
    };
    try {
        isolate(sandbox);
        dataDir = sandbox.filePath("data/AegisAuth");
        configDir = sandbox.filePath("config/AegisAuth");
        databasePath = dataDir + "/aegis.sqlite3";
        pepperPath = configDir + "/pepper.key";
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
