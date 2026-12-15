#include "database/server_store.h"

#include <QScopeGuard>
#include <QSqlError>
#include <QStandardPaths>
#include <QUuid>

namespace {
void migrateServer(QSqlDatabase &db)
{
    QSqlQuery query(db);
    auto execute = [&](const QString &sql) {
        if (!query.exec(sql))
            throw std::runtime_error("Ошибка подготовки серверной базы.");
    };
    auto number = [&](const QString &sql) {
        execute(sql);
        if (!query.next())
            throw std::runtime_error("Ошибка проверки схемы.");
        const auto result = query.value(0).toInt();
        query.finish();
        return result;
    };
    execute("PRAGMA foreign_keys=ON");
    execute("PRAGMA trusted_schema=OFF");
    if (number("PRAGMA foreign_keys") != 1)
        throw std::runtime_error("Не удалось включить внешние ключи.");
    execute("BEGIN IMMEDIATE");
    // При исключении Database закроет соединение, SQLite откатит незавершённую миграцию.
    const int version = number("PRAGMA user_version");
    const int application = number("PRAGMA application_id");
    if (!version && !application && number("SELECT count(*) FROM sqlite_schema") == 0) {
        execute(R"(CREATE TABLE users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL COLLATE NOCASE UNIQUE
                CHECK(length(username) BETWEEN 3 AND 32 AND username NOT GLOB '*[^A-Za-z0-9_.-]*'),
            password_hash TEXT NOT NULL CHECK(length(password_hash)>0),
            role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin','owner')),
            disabled INTEGER NOT NULL DEFAULT 0 CHECK(disabled IN (0,1) AND (role!='owner' OR disabled=0)),
            session_stamp INTEGER NOT NULL DEFAULT 1 CHECK(session_stamp>0),
            failures INTEGER NOT NULL DEFAULT 0 CHECK(failures BETWEEN 0 AND 5),
            locked_until INTEGER NOT NULL DEFAULT 0,
            created INTEGER NOT NULL
        ) STRICT)");
        execute("CREATE UNIQUE INDEX sole_owner ON users(role) WHERE role='owner'");
        execute(R"(CREATE TRIGGER protect_owner BEFORE DELETE ON users WHEN OLD.role='owner'
                   BEGIN SELECT RAISE(ABORT,'owner'); END)");
        execute(R"(CREATE TRIGGER fixed_owner BEFORE UPDATE OF role ON users
                   WHEN NEW.role='owner' OR OLD.role='owner' BEGIN SELECT RAISE(ABORT,'owner'); END)");
        execute(R"(CREATE TABLE login_attempts(
            id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users ON DELETE SET NULL,
            at INTEGER NOT NULL, success INTEGER NOT NULL CHECK(success IN (0,1))
        ) STRICT)");
        execute("CREATE INDEX user_history ON login_attempts(user_id,at)");
        execute(R"(CREATE TABLE audit_log(
            id INTEGER PRIMARY KEY, at INTEGER NOT NULL, event TEXT NOT NULL,
            actor TEXT, target TEXT
        ) STRICT)");
        execute(R"(CREATE TABLE sessions(
            digest BLOB PRIMARY KEY CHECK(length(digest)=32),
            user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
            session_stamp INTEGER NOT NULL, role TEXT NOT NULL,
            created INTEGER NOT NULL, seen INTEGER NOT NULL CHECK(seen>=created)
        ) STRICT)");
        execute("CREATE INDEX user_sessions ON sessions(user_id)");
        execute(R"(CREATE TABLE admin_invitations(
            digest BLOB PRIMARY KEY CHECK(length(digest)=32),
            user_id INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
            created INTEGER NOT NULL, expires INTEGER NOT NULL CHECK(expires>created),
            state TEXT NOT NULL CHECK(state IN ('pending','used','revoked','expired'))
        ) STRICT)");
        execute("CREATE UNIQUE INDEX pending_invite ON admin_invitations(user_id) WHERE state='pending'");
        execute(R"(CREATE TRIGGER invalidate AFTER UPDATE OF password_hash,disabled,role ON users
                   BEGIN
                       UPDATE users SET session_stamp=session_stamp+1 WHERE id=NEW.id;
                       DELETE FROM sessions WHERE user_id=NEW.id;
                       UPDATE admin_invitations SET state='revoked'
                           WHERE user_id=NEW.id AND state='pending';
                   END)");
        execute(R"(CREATE TABLE rate_limits(
            at INTEGER NOT NULL, operation TEXT NOT NULL, ip TEXT NOT NULL, account TEXT COLLATE NOCASE
        ) STRICT)");
        execute("CREATE INDEX recent_limits ON rate_limits(at)");
        execute("PRAGMA application_id=1094799955");
        execute("PRAGMA user_version=1");
    } else if (version != 1 || application != 1094799955) {
        throw std::runtime_error("Чужая или неизвестная версия серверной базы.");
    }
    if (number("SELECT count(*) FROM pragma_foreign_key_check"))
        throw std::runtime_error("Нарушена целостность серверной базы.");
    execute("COMMIT");
}
}

ServerStore::ServerStore()
    : database_(QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation),
                "server.sqlite3", migrateServer),
      passwords(QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation),
                database_.hasUsers() ? PasswordHasher::PepperPolicy::RequireExisting
                                     : PasswordHasher::PepperPolicy::CreateIfMissing)
{
}

void ServerStore::checkEmptyInitialization(const QString &path)
{
    const auto source = QUuid::createUuid().toString();
    const auto reference = QUuid::createUuid().toString();
    const auto cleanup = qScopeGuard([&] {
        QSqlDatabase::removeDatabase(source);
        QSqlDatabase::removeDatabase(reference);
    });
    auto db = QSqlDatabase::addDatabase("QSQLITE", source);
    db.setConnectOptions("QSQLITE_OPEN_READONLY");
    db.setDatabaseName(path);
    auto empty = QSqlDatabase::addDatabase("QSQLITE", reference);
    empty.setDatabaseName(":memory:");
    if (!db.open() || !empty.open() || !db.transaction())
        throw std::runtime_error("Не удалось открыть базу для проверки восстановления.");
    // Эталон формируется только в памяти. Не выполняем миграцию проверяемой базы.
    migrateServer(empty);
    auto rows = [](QSqlDatabase &connection, const QString &sql) {
        QSqlQuery query(connection);
        if (!query.exec(sql))
            throw std::runtime_error("Не удалось проверить исходную базу SQLite.");
        QStringList values;
        while (ServerStore::next(query))
            values.append(query.value(0).toString());
        return values;
    };
    rows(db, "PRAGMA trusted_schema=OFF");
    const QString schema = "SELECT quote(type)||quote(name)||quote(tbl_name)||quote(sql) "
                           "FROM sqlite_schema ORDER BY type,name";
    if (rows(db, "PRAGMA application_id") != QStringList{"1094799955"}
        || rows(db, "PRAGMA user_version") != QStringList{"1"}
        || rows(db, "PRAGMA journal_mode") != QStringList{"delete"}
        || rows(db, schema) != rows(empty, schema)
        || rows(db, "PRAGMA integrity_check") != QStringList{"ok"})
        throw std::runtime_error("Восстановление отклонено. Проверьте схему и целостность базы.");
    for (const QString table : {"users", "login_attempts", "audit_log", "sessions",
                                 "admin_invitations", "rate_limits", "sqlite_sequence"}) {
        if (!rows(db, "SELECT 1 FROM " + table + " LIMIT 1").isEmpty())
            throw std::runtime_error("Восстановление отклонено. В базе есть данные.");
    }
}

void ServerStore::requireOwner()
{
    if (!scalar("SELECT EXISTS(SELECT 1 FROM users WHERE role='owner')").toBool())
        throw std::runtime_error("Сначала создайте владельца локально с --init-owner.");
}

QSqlQuery ServerStore::run(const QString &sql, const QVariantList &values)
{
    QSqlQuery query(database_.database_);
    query.setForwardOnly(true);
    if (!query.prepare(sql))
        throw std::runtime_error("Ошибка подготовки запроса SQLite.");
    for (const auto &value : values)
        query.addBindValue(value);
    if (!query.exec())
        throw std::runtime_error("Ошибка выполнения запроса SQLite.");
    return query;
}

bool ServerStore::next(QSqlQuery &query)
{
    if (query.next())
        return true;
    if (query.lastError().isValid())
        throw std::runtime_error("Ошибка чтения записи.");
    return false;
}

QVariant ServerStore::scalar(const QString &sql, const QVariantList &values)
{
    auto query = run(sql, values);
    if (!next(query))
        throw std::runtime_error("Запись отсутствует.");
    return query.value(0);
}

void ServerStore::audit(qint64 now, const QString &event, const QString &actor, const QString &target)
{
    run("INSERT INTO audit_log(at,event,actor,target) VALUES(?,?,?,?)",
        {now, event, actor, target});
}

ServerTransaction::ServerTransaction(ServerStore &store) : db_(store.database_.database_)
{
    store.run("BEGIN IMMEDIATE");
}

ServerTransaction::~ServerTransaction()
{
    if (active_ && !db_.rollback())
        db_.close();
}

void ServerTransaction::commit()
{
    if (!db_.commit())
        throw std::runtime_error("Ошибка сохранения изменений.");
    active_ = false;
}
