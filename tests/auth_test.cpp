#include "core/app_storage.h"
#include "core/auth_service.h"
#include "database/schema.h"
#include "security/auth_policy.h"
#include "security/private_directory.h"
#include "test_support.h"

#include <QMap>
#include <QScopeGuard>
#include <QUuid>

#include <cstdlib>
#include <future>

using namespace TestSupport;

namespace {
qint64 now = 1700000000;
qint64 testTime()
{
    return now;
}

QString testPassword()
{
    return QUuid::createUuid().toString();
}

struct Fixture
{
    AppStorage storage;
    AuthService admin{storage, testTime};
    AuthService user{storage, testTime};
    QString adminPassword = testPassword();
    QString password = testPassword();

    Fixture()
    {
        admin.setupAdmin("Manager", adminPassword);
        admin.registerUser("Reader", password);
        check(admin.login("Manager", adminPassword));
        check(user.login("Reader", password));
    }
};

void setup()
{
    AppStorage storage;
    AuthService service(storage, testTime);
    const auto password = testPassword();
    check(service.needsSetup());
    expectError<AuthError>([&] { service.registerUser("abc", password); });
    expectError<AuthError>([&] { service.setupAdmin("ab", password); });
    check(service.needsSetup());
    service.setupAdmin("Manager", password);
    check(!service.needsSetup());
    expectError<AuthError>([&] { service.setupAdmin("Other", password); });
    check(service.login("MANAGER", password));
    check(service.profile().role == Role::Admin);
    check(service.listUsers().size() == 1);
}

void competingSetup()
{
    AppStorage initial;
    auto create = [](const QString &name) {
        AppStorage storage;
        AuthService service(storage, testTime);
        try {
            service.setupAdmin(name, testPassword());
            return true;
        } catch (const AuthError &) {
            return false;
        }
    };
    auto first = std::async(std::launch::async, create, "Alpha");
    auto second = std::async(std::launch::async, create, "Bravo");
    check(first.get() != second.get());
    check(scalar("SELECT count(*) FROM users WHERE role='admin'").toInt() == 1);
    check(scalar("SELECT count(*) FROM audit_log WHERE event_type='admin_created'").toInt() == 1);
}

void registration()
{
    AppStorage storage;
    AuthService auth(storage, testTime);
    auth.setupAdmin("Boss", testPassword());
    const QString password = QStringLiteral(" Яйцо 🧩 Test!? ");
    check(password.toUcs4().size() == 15);
    for (const QString &name : QStringList{"", "xy", "имя", "a b", "foo\n", "a+b", QString(33, 'a')}) {
        expectError<AuthError>([&] { auth.registerUser(name, password); });
    }
    expectError<AuthError>([&] { auth.registerUser("Test", password.mid(1)); });
    expectError<AuthError>([&] { auth.registerUser("Test", QString(129, 'x')); });
    auth.registerUser("X_1", password);
    auth.registerUser(QString(30, 'a') + ".-", QString(128, 'z'));
    expectError<AuthError>([&] { auth.registerUser("X_1", password); });
    expectError<AuthError>([&] { auth.registerUser("x_1", password); });
    check(!auth.login("X_1", password.trimmed()));
    check(!auth.login("X_1", password.toLower()));
    check(auth.login("x_1", password));
    check(auth.profile().username == "X_1" && auth.profile().role == Role::User);
}

void login()
{
    Fixture f;
    check(!f.user.login("Stranger", f.password));
    expectError<AuthError>([&] { f.user.profile(); });
    check(!f.user.login("Reader", testPassword()));
    check(scalar("SELECT failed_attempts FROM users WHERE username='Reader'").toInt() == 1);
    now += 4;
    check(f.user.login("READER", f.password));
    check(f.user.profile().lastLoginAt == now);
    check(scalar("SELECT failed_attempts FROM users WHERE username='Reader'").toInt() == 0);
    const auto history = f.user.loginHistory();
    check(history.size() == 3 && history.first().success && !history[1].success);
    check(f.admin.loginHistory().size() == 1);
    // Отсутствие Pepper должно прервать и фиктивное, и обычное вычисление.
    const auto key = QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation)
                     + "/pepper.key";
    check(QFile::rename(key, key + ".bak"));
    expectError([&] { (void)f.user.login("Missing", f.password); });
    expectError([&] { (void)f.user.login("Reader", f.password); });
    check(QFile::rename(key + ".bak", key));
    check(f.user.login("Reader", f.password));
    f.user.logout();
    expectError<AuthError>([&] { f.user.profile(); });
    expectError<AuthError>([&] { f.user.loginHistory(); });
}

void lockout()
{
    const auto password = testPassword();
    const auto start = now;
    {
        AppStorage storage;
        AuthService auth(storage, testTime);
        auth.setupAdmin("Manager", password);
        for (int i = 0; i < 4; ++i) {
            check(!auth.login("manager", testPassword()));
        }
        check(scalar("SELECT failed_attempts FROM users").toInt() == 4);
        check(scalar("SELECT locked_until FROM users").isNull());
        check(!auth.login("MANAGER", testPassword()));
        check(scalar("SELECT failed_attempts FROM users").toInt() == 5);
        check(scalar("SELECT locked_until FROM users").toLongLong() == start + 60);
    }
    AppStorage reopened;
    AuthService auth(reopened, testTime);
    now += 59;
    check(!auth.login("Manager", password));
    check(scalar("SELECT locked_until FROM users").toLongLong() == start + 60);
    check(scalar("SELECT failed_attempts FROM users").toInt() == 5);
    check(scalar("SELECT reason FROM login_attempts ORDER BY id DESC LIMIT 1") == "locked");
    ++now;
    check(!auth.login("Manager", testPassword()));
    check(scalar("SELECT failed_attempts FROM users").toInt() == 1);
    check(scalar("SELECT locked_until FROM users").isNull());
    check(auth.login("Manager", password));
    check(scalar("SELECT count(*) FROM audit_log WHERE event_type='temporary_lock'").toInt() == 1);
}

void throttle()
{
    const auto password = testPassword();
    {
        AppStorage storage;
        AuthService auth(storage, testTime);
        auth.setupAdmin("Manager", password);
        for (int i = 0; i < AuthPolicy::globalLimit; ++i) {
            check(!auth.login("Missing" + QString::number(i), password));
        }
        check(scalar("SELECT count(*) FROM login_attempts WHERE reason='unknown'").toInt() == 20);
        check(scalar("SELECT count(DISTINCT username) FROM login_attempts").toInt() == 1);
    }
    AppStorage reopened;
    AuthService auth(reopened, testTime);
    now += 59;
    check(!auth.login("Another", password));
    check(!auth.login("Manager", password));
    check(scalar("SELECT count(*) FROM login_attempts WHERE reason='rate_limited'").toInt() == 2);
    check(scalar("SELECT failed_attempts FROM users").toInt() == 0);
    ++now;
    check(auth.login("Manager", password));
}

void passwordChange()
{
    Fixture f;
    AuthService other(f.storage, testTime);
    check(other.login("Reader", f.password));
    const auto replacement = testPassword();
    expectError<AuthError>([&] { f.user.changePassword(testPassword(), replacement); });
    expectError<AuthError>([&] { f.user.changePassword(f.password, "short"); });
    f.user.changePassword(f.password, replacement);
    check(f.user.profile().username == "Reader");
    expectError<AuthError>([&] { other.profile(); });
    check(!other.login("Reader", f.password));
    check(other.login("Reader", replacement));
}

void permissions()
{
    Fixture f;
    expectError<AuthError>([&] { f.user.listUsers(); });
    expectError<AuthError>([&] { f.user.auditLog(); });
    expectError<AuthError>([&] { f.user.setDisabled("Manager", true); });
    expectError<AuthError>([&] { f.user.setDisabled("Reader", false); });
    expectError<AuthError>([&] { f.user.deleteUser("Manager"); });
    check(f.admin.listUsers().size() == 2);
    check(scalar("SELECT count(*) FROM audit_log WHERE event_type='access_denied' "
                 "AND actor_name='Reader'").toInt() == 5);
}

void administration()
{
    Fixture f;
    AppStorage otherStorage;
    AuthService other(otherStorage, testTime);
    check(other.login("Reader", f.password));
    f.admin.setDisabled("reader", true);
    expectError<AuthError>([&] { f.user.loginHistory(); });
    check(!f.user.login("Reader", f.password));
    const auto users = f.admin.listUsers({"EAd", Role::User, true});
    check(users.size() == 1 && users[0].username == "Reader");
    check(f.admin.listUsers({"%", {}, {}}).isEmpty());
    f.admin.setDisabled("Reader", false);
    expectError<AuthError>([&] { other.profile(); });
    check(f.user.login("Reader", f.password));
    check(other.login("Reader", f.password));
    f.admin.deleteUser("READER");
    expectError<AuthError>([&] { f.user.profile(); });
    f.admin.registerUser("Reader", f.password);
    expectError<AuthError>([&] { other.profile(); });
    check(other.login("Reader", f.password));
    check(other.loginHistory().size() == 1);
}

void lastAdmin()
{
    Fixture f;
    expectError<AuthError>([&] { f.admin.setDisabled("MANAGER", true); });
    expectError<AuthError>([&] { f.admin.deleteUser("Manager"); });
    QSqlQuery query(connection());
    check(!query.exec("UPDATE users SET role='user' WHERE role='admin'"));
    check(!query.exec("DELETE FROM users WHERE role='admin'"));
    check(!query.exec("UPDATE users SET is_disabled=1 WHERE role='admin'"));
    check(query.exec("UPDATE users SET role='admin' WHERE username='Reader'"));
    expectError<AuthError>([&] { f.user.profile(); });
    f.admin.setDisabled("Reader", true);
    expectError<AuthError>([&] { f.admin.deleteUser("Manager"); });
    check(f.admin.profile().role == Role::Admin);
}

void audit()
{
    Fixture f;
    const auto replacement = testPassword();
    f.user.changePassword(f.password, replacement);
    check(!f.user.login("Reader", f.password));
    f.admin.setDisabled("Reader", true);
    f.admin.setDisabled("Reader", false);
    f.admin.deleteUser("Reader");
    const auto events = f.admin.auditLog();
    QStringList types;
    for (const auto &event : events) {
        types << event.type;
        check(!event.description.contains(f.password) && !event.description.contains(replacement));
        check(!event.description.contains("$argon2"));
        if (event.type == "password_changed") {
            check(event.actor == "Reader" && event.target == "Reader");
        }
    }
    check(types == QStringList({"user_deleted", "user_enabled", "user_disabled", "login_failed",
                                "password_changed", "login_success", "login_success",
                                "user_registered", "admin_created"}));
    check(events.first().actor == "Manager" && events.first().target == "Reader");
    check(scalar("SELECT count(*) FROM login_attempts WHERE user_id IS NULL "
                 "AND username='Reader'").toInt() == 2);
}

void deletedIdentity()
{
    Fixture f;
    const auto oldId = scalar("SELECT id FROM users WHERE username='Reader'").toLongLong();
    check(oldId == scalar("SELECT max(id) FROM users").toLongLong());
    f.admin.deleteUser("Reader");
    const auto password = testPassword();
    f.admin.registerUser("READER", password);
    check(scalar("SELECT id FROM users WHERE username='reader'").toLongLong() > oldId);
    // До этого вызова старая сессия не обращалась к базе после удаления.
    expectError<AuthError>([&] { f.user.changePassword(password, testPassword()); });
    expectError<AuthError>([&] { f.user.profile(); });
    check(f.user.login("reader", password));
    check(f.user.loginHistory().size() == 1);
}

void revokedPrivileges()
{
    Fixture f;
    QSqlQuery query(connection());
    check(query.exec("UPDATE users SET role='admin' WHERE username='Reader'"));
    expectError<AuthError>([&] { f.user.auditLog(); });
    check(f.user.login("Reader", f.password));
    check(f.user.listUsers().size() == 2);
    check(query.exec("UPDATE users SET role='user' WHERE username='Reader'"));
    expectError<AuthError>([&] { f.user.deleteUser("Manager"); });
    expectError<AuthError>([&] { f.user.profile(); });
    check(f.admin.listUsers().size() == 2);
    check(f.user.login("Reader", f.password));
    expectError<AuthError>([&] { f.user.setDisabled("Manager", true); });
    check(!f.admin.profile().disabled);
}

template<typename Operation>
void legacyDatabase(int version, Operation operation)
{
    const auto path = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    ensurePrivateDirectory(path);
    const auto cleanup = qScopeGuard([] { QSqlDatabase::removeDatabase("legacy"); });
    auto db = QSqlDatabase::addDatabase("QSQLITE", "legacy");
    db.setDatabaseName(path + "/aegis.sqlite3");
    check(db.open());
    check(QFile::setPermissions(db.databaseName(), QFile::ReadOwner | QFile::WriteOwner));
    migrateSchema(db, version);
    check(scalar("PRAGMA user_version").toInt() == version);
    QSqlQuery query(db);
    operation(query, db);
}

QString legacyHash(const QString &password)
{
    PasswordHasher hasher(QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation),
                          PasswordHasher::PepperPolicy::CreateIfMissing);
    return hasher.hash(password.toUtf8());
}

void migration()
{
    const auto password = testPassword();
    const auto hash = legacyHash(password);
    legacyDatabase(1, [&](QSqlQuery &query, QSqlDatabase &) {
        check(query.prepare("INSERT INTO users(username, password_hash, role) "
                            "VALUES ('Manager', ?, 'admin'), ('manager', ?, 'user')"));
        query.addBindValue(hash);
        query.addBindValue(hash);
        check(query.exec());
        check(query.exec("INSERT INTO audit_log(target_id,event_type,description) "
                         "VALUES (1,'admin_created','event')"));
    });
    expectError([] { AppStorage conflict; });
    check(QSqlDatabase::connectionNames().isEmpty());
    legacyDatabase(1, [](QSqlQuery &query, QSqlDatabase &) {
        check(scalar("SELECT count(*) FROM users").toInt() == 2);
        check(query.exec("UPDATE users SET username='Renamed' WHERE role='user'"));
    });
    AppStorage upgraded;
    AuthService auth(upgraded, testTime);
    check(scalar("PRAGMA user_version").toInt() == 4);
    check(auth.login("manager", password));
    check(auth.listUsers().size() == 2);
    check(auth.auditLog().last().target == "Manager");
}

void migrateLockedAccount()
{
    const auto password = testPassword();
    const auto hash = legacyHash(password);
    QString stamp;
    legacyDatabase(2, [&](QSqlQuery &query, QSqlDatabase &) {
        check(query.prepare("INSERT INTO users(id,username,password_hash,role,is_disabled,"
                            "failed_attempts,locked_until,created_at,last_login_at) "
                            "VALUES (7,'Boss',?,'admin',0,0,NULL,20,30),"
                            "(42,'Reader',?,'user',0,5,?,21,31),(43,'Inactive',?,'user',1,0,NULL,22,NULL)"));
        query.addBindValue(hash);
        query.addBindValue(hash);
        query.addBindValue(now + 60);
        query.addBindValue(hash);
        check(query.exec());
        stamp = scalar("SELECT session_stamp FROM users WHERE id=42").toString();
        check(!stamp.isEmpty());
        check(query.exec("INSERT INTO login_attempts(user_id,username,success,reason,created_at) "
                         "VALUES (42,'Reader',0,'wrong_password',31)"));
        check(query.exec("INSERT INTO audit_log(actor_id,target_id,actor_name,target_name,"
                         "event_type,description) VALUES (7,42,'Boss','Reader','test','event')"));
    });
    AppStorage storage;
    AuthService auth(storage, testTime);
    check(scalar("PRAGMA foreign_keys").toBool());
    check(scalar("SELECT count(*) FROM pragma_foreign_key_check").toInt() == 0);
    check(scalar("SELECT count(*) FROM users").toInt() == 3);
    check(scalar("SELECT session_stamp FROM users WHERE id=42 AND created_at=21 "
                 "AND last_login_at=31 AND failed_attempts=5").toString() == stamp);
    check(scalar("SELECT user_id FROM login_attempts").toInt() == 42);
    check(scalar("SELECT count(*) FROM audit_log WHERE actor_id=7 AND target_id=42 "
                 "AND actor_name='Boss' AND target_name='Reader'").toInt() == 1);
    check(!auth.login("Inactive", password));
    check(!auth.login("Reader", password));
    check(scalar("SELECT locked_until FROM users WHERE id=42").toLongLong() == now + 60);
    now += 60;
    check(auth.login("READER", password));
    check(auth.loginHistory().size() == 3);
    check(auth.login("boss", password));
    expectError<AuthError>([&] { auth.deleteUser("Boss"); });
    auth.deleteUser("Inactive");
    auth.registerUser("NewUser", password);
    check(scalar("SELECT id FROM users WHERE username='newuser'").toInt() > 43);
}

void migrateAttempts()
{
    legacyDatabase(3, [](QSqlQuery &query, QSqlDatabase &) {
        check(query.exec("INSERT INTO login_attempts(username,success,reason,created_at) "
                         "VALUES ('Reader',1,'success',10),('Reader',0,'wrong_password',11)"));
    });
    AppStorage upgraded;
    check(scalar("PRAGMA user_version").toInt() == 4);
    check(scalar("SELECT count(*) FROM login_attempts WHERE occurrences=1").toInt() == 2);
    check(scalar("SELECT created_at FROM login_attempts WHERE success=1").toInt() == 10);
    check(scalar("PRAGMA foreign_keys").toBool());
    QSqlQuery query(connection());
    check(!query.exec("UPDATE login_attempts SET occurrences=0"));
}

void migrationRollback()
{
    legacyDatabase(2, [](QSqlQuery &query, QSqlDatabase &db) {
        // Ошибка в ссылке должна быть обнаружена после замены users, до COMMIT.
        check(query.exec("PRAGMA foreign_keys=OFF"));
        check(query.exec("INSERT INTO audit_log(actor_id,event_type,description) "
                         "VALUES (77,'test','event')"));
        check(query.exec("PRAGMA foreign_keys=ON"));
        expectError([&] { migrateSchema(db); });
        check(scalar("PRAGMA user_version").toInt() == 2);
        check(scalar("PRAGMA foreign_keys").toBool());
        check(scalar("SELECT actor_id FROM audit_log").toInt() == 77);
        check(scalar("SELECT count(*) FROM sqlite_master WHERE name='users_login_nocase'").toInt() == 1);
        check(scalar("SELECT count(*) FROM sqlite_master WHERE name='users_v3'").toInt() == 0);
    });
}

void atomicity()
{
    AppStorage storage;
    AuthService auth(storage, testTime);
    QSqlQuery query(connection());
    const auto password = testPassword();
    const auto failAudit = "CREATE TRIGGER break_audit BEFORE INSERT ON audit_log "
                           "BEGIN SELECT RAISE(ABORT,'test'); END";
    check(query.exec(failAudit));
    expectError([&] { auth.setupAdmin("Manager", password); });
    check(auth.needsSetup());
    check(query.exec("DROP TRIGGER break_audit"));
    auth.setupAdmin("Manager", password);
    check(query.exec(failAudit));
    expectError([&] { auth.registerUser("Reader", password); });
    expectError([&] { (void)auth.login("Manager", testPassword()); });
    expectError([&] { (void)auth.login("Manager", password); });
    check(scalar("SELECT count(*) FROM users").toInt() == 1);
    check(scalar("SELECT failed_attempts FROM users").toInt() == 0);
    check(scalar("SELECT last_login_at FROM users").isNull());
    check(scalar("SELECT count(*) FROM login_attempts").toInt() == 0);
    check(query.exec("DROP TRIGGER break_audit"));
    expectError<AuthError>([&] { auth.profile(); });
}
}

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);
    QTemporaryDir sandbox;
    const QMap<QString, void (*)()> cases{
        {"setup", setup}, {"competing_setup", competingSetup}, {"registration", registration},
        {"login", login}, {"lockout", lockout}, {"throttle", throttle},
        {"password_change", passwordChange}, {"permissions", permissions},
        {"administration", administration}, {"last_admin", lastAdmin},
        {"audit", audit}, {"atomicity", atomicity}, {"migration", migration},
        {"migrate_locked", migrateLockedAccount}, {"migration_rollback", migrationRollback},
        {"migrate_attempts", migrateAttempts},
        {"deleted_identity", deletedIdentity}, {"revoked_privileges", revokedPrivileges}
    };
    try {
        isolate(sandbox);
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
