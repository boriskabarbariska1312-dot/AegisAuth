#include "database/schema.h"

#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QVariant>

#include <stdexcept>

namespace {
constexpr const char *migration1[] = {
    R"(CREATE TABLE users (
        id INTEGER PRIMARY KEY,
        username TEXT NOT NULL UNIQUE CHECK (length(trim(username)) > 0),
        password_hash TEXT NOT NULL CHECK (password_hash GLOB '$argon2id$v=19$*$*$*'),
        role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
        is_disabled INTEGER NOT NULL DEFAULT 0 CHECK (is_disabled IN (0, 1)),
        failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
        locked_until INTEGER CHECK (locked_until >= 0),
        created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')) CHECK (created_at >= 0),
        last_login_at INTEGER CHECK (last_login_at >= 0)
    ) STRICT)",
    R"(CREATE TABLE login_attempts (
        id INTEGER PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
        username TEXT NOT NULL CHECK (length(trim(username)) > 0),
        success INTEGER NOT NULL CHECK (success IN (0, 1)),
        reason TEXT NOT NULL CHECK (length(trim(reason)) > 0),
        created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')) CHECK (created_at >= 0)
    ) STRICT)",
    R"(CREATE TABLE audit_log (
        id INTEGER PRIMARY KEY,
        actor_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
        target_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
        event_type TEXT NOT NULL CHECK (length(trim(event_type)) > 0),
        description TEXT NOT NULL CHECK (length(trim(description)) > 0),
        created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')) CHECK (created_at >= 0)
    ) STRICT)",
    "CREATE INDEX attempts_user_time ON login_attempts(user_id, created_at)",
    "CREATE INDEX attempts_name_time ON login_attempts(username, created_at)",
    "CREATE INDEX attempts_time ON login_attempts(created_at)",
    "CREATE INDEX audit_actor_time ON audit_log(actor_id, created_at)",
    "CREATE INDEX audit_target_time ON audit_log(target_id, created_at)",
    "CREATE INDEX audit_time ON audit_log(created_at)",
    "PRAGMA user_version = 1"
};

constexpr const char *migration2[] = {
    "CREATE UNIQUE INDEX users_login_nocase ON users(username COLLATE NOCASE)",
    "CREATE INDEX admitted_attempts ON login_attempts(created_at) WHERE reason <> 'rate_limited'",
    "ALTER TABLE users ADD COLUMN session_stamp TEXT NOT NULL DEFAULT ''",
    "UPDATE users SET session_stamp = hex(randomblob(16))",
    "ALTER TABLE audit_log ADD COLUMN actor_name TEXT",
    "ALTER TABLE audit_log ADD COLUMN target_name TEXT",
    R"(UPDATE audit_log SET actor_name = (SELECT username FROM users WHERE id = actor_id),
                            target_name = (SELECT username FROM users WHERE id = target_id))",
    "PRAGMA user_version = 2"
};

constexpr const char *userObjects[] = {
    "CREATE INDEX users_lock_expiry ON users(locked_until) WHERE locked_until IS NOT NULL",
    R"(CREATE TRIGGER stamp_created AFTER INSERT ON users BEGIN
        UPDATE users SET session_stamp = hex(randomblob(16)) WHERE id = NEW.id;
    END)",
    R"(CREATE TRIGGER stamp_changed AFTER UPDATE OF is_disabled, role, password_hash ON users
        WHEN OLD.is_disabled <> NEW.is_disabled OR OLD.role <> NEW.role
             OR OLD.password_hash <> NEW.password_hash
        BEGIN
            UPDATE users SET session_stamp = hex(randomblob(16)) WHERE id = NEW.id;
        END)",
    R"(CREATE TRIGGER protect_admin_delete BEFORE DELETE ON users
        WHEN OLD.role = 'admin' AND OLD.is_disabled = 0 AND NOT EXISTS (
            SELECT 1 FROM users WHERE role = 'admin' AND is_disabled = 0 AND id <> OLD.id)
        BEGIN SELECT RAISE(ABORT, 'last_admin'); END)",
    R"(CREATE TRIGGER protect_admin_update BEFORE UPDATE OF role, is_disabled ON users
        WHEN OLD.role = 'admin' AND OLD.is_disabled = 0
             AND (NEW.role <> 'admin' OR NEW.is_disabled <> 0) AND NOT EXISTS (
            SELECT 1 FROM users WHERE role = 'admin' AND is_disabled = 0 AND id <> OLD.id)
        BEGIN SELECT RAISE(ABORT, 'last_admin'); END)"
};

constexpr const char *migration3[] = {
    R"(CREATE TABLE users_v3 (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL COLLATE NOCASE UNIQUE CHECK (length(trim(username)) > 0),
        password_hash TEXT NOT NULL CHECK (password_hash GLOB '$argon2id$v=19$*$*$*'),
        role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
        is_disabled INTEGER NOT NULL DEFAULT 0 CHECK (is_disabled IN (0, 1)),
        failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
        locked_until INTEGER CHECK (locked_until >= 0),
        created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')) CHECK (created_at >= 0),
        last_login_at INTEGER CHECK (last_login_at >= 0),
        session_stamp TEXT NOT NULL DEFAULT ''
    ) STRICT)",
    R"(INSERT INTO users_v3 (id, username, password_hash, role, is_disabled, failed_attempts,
                             locked_until, created_at, last_login_at, session_stamp)
       SELECT id, username, password_hash, role, is_disabled, failed_attempts,
              locked_until, created_at, last_login_at, session_stamp FROM users)",
    "DROP TABLE users",
    "ALTER TABLE users_v3 RENAME TO users",
    "PRAGMA user_version = 3"
};

constexpr const char *migration4[] = {
    "ALTER TABLE login_attempts ADD COLUMN occurrences INTEGER NOT NULL DEFAULT 1 CHECK (occurrences > 0)",
    "CREATE INDEX limited_attempts ON login_attempts(created_at) WHERE reason='rate_limited'",
    "PRAGMA user_version = 4"
};

void setForeignKeys(QSqlQuery &query, bool enabled)
{
    if (!query.exec(enabled ? "PRAGMA foreign_keys = ON" : "PRAGMA foreign_keys = OFF")
        || !query.exec("PRAGMA foreign_keys") || !query.next()
        || query.value(0).toBool() != enabled) {
        throw std::runtime_error("Не удалось настроить внешние ключи SQLite.");
    }
    query.finish();
}

int schemaVersion(QSqlQuery &query)
{
    if (!query.exec("PRAGMA user_version") || !query.next()) {
        throw std::runtime_error("Ошибка чтения версии схемы SQLite.");
    }
    const int version = query.value(0).toInt();
    query.finish();
    return version;
}

template<size_t N>
void applyMigration(QSqlQuery &query, const char *const (&statements)[N])
{
    for (const auto *statement : statements) {
        if (!query.exec(QString::fromLatin1(statement))) {
            throw std::runtime_error("Не удалось обновить схему базы данных.");
        }
    }
}
}

void migrateSchema(QSqlDatabase &database, int targetVersion)
{
    if (targetVersion < 1 || targetVersion > currentSchemaVersion) {
        throw std::runtime_error("Целевая версия схемы не поддерживается.");
    }
    QSqlQuery query(database);
    if (schemaVersion(query) == targetVersion) {
        setForeignKeys(query, true);
        return;
    }
    // DROP TABLE при активных внешних ключах обнулил бы ссылки в журналах.
    // SQLite позволяет менять этот режим только вне транзакции.
    setForeignKeys(query, false);
    if (!query.exec("BEGIN IMMEDIATE")) {
        setForeignKeys(query, true);
        throw std::runtime_error("Не удалось начать транзакцию обновления базы данных.");
    }
    try {
        // Другое соединение могло завершить миграцию, пока мы ждали блокировку.
        const int version = schemaVersion(query);
        if (version < 0 || version > targetVersion) {
            throw std::runtime_error("Версия схемы базы данных не поддерживается.");
        }
        if (version == 0) {
            applyMigration(query, migration1);
        }
        if (version < 2 && targetVersion >= 2) {
            if (!query.exec(QStringLiteral(
                    "SELECT EXISTS(SELECT 1 FROM users GROUP BY username COLLATE NOCASE "
                    "HAVING count(*) > 1)")) || !query.next()) {
                throw std::runtime_error("Не удалось проверить уникальность логинов.");
            }
            if (query.value(0).toBool()) {
                throw std::runtime_error("Миграция отменена. Найдены совпадающие без учёта регистра логины.");
            }
            query.finish();
            applyMigration(query, migration2);
        }
        if (version < 3 && targetVersion >= 3) {
            applyMigration(query, migration3);
        }
        if (version < targetVersion) {
            if (version < 3 && targetVersion >= 2) {
                applyMigration(query, userObjects);
            }
            if (targetVersion >= 4) {
                applyMigration(query, migration4);
            }
            if (!query.exec("PRAGMA foreign_key_check") || query.next() || query.lastError().isValid()) {
                throw std::runtime_error("Миграция отменена из-за нарушения внешних ключей.");
            }
            query.finish();
        }
        if (!database.commit()) {
            throw std::runtime_error("Не удалось сохранить изменения схемы базы данных.");
        }
    } catch (...) {
        query.finish();
        if (!database.rollback()) {
            database.close();
            throw std::runtime_error("Не удалось откатить транзакцию миграции.");
        }
        setForeignKeys(query, true);
        throw;
    }
    setForeignKeys(query, true);
}
