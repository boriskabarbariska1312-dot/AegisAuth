#include "database/schema.h"

#include <QSqlDatabase>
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
}

void migrateSchema(QSqlDatabase &database)
{
    QSqlQuery query(database);
    if (!query.exec(QStringLiteral("BEGIN IMMEDIATE"))) {
        throw std::runtime_error("Не удалось начать транзакцию обновления базы данных.");
    }

    try {
        if (!query.exec(QStringLiteral("PRAGMA user_version")) || !query.next()) {
            throw std::runtime_error("Ошибка чтения версии схемы SQLite.");
        }
        const int version = query.value(0).toInt();
        query.finish();
        if (version == 0) {
            for (const auto *statement : migration1) {
                if (!query.exec(QString::fromLatin1(statement))) {
                    throw std::runtime_error("Не удалось создать схему базы данных.");
                }
            }
        } else if (version != 1) {
            throw std::runtime_error("Версия схемы базы данных не поддерживается.");
        }

        if (!database.commit()) {
            throw std::runtime_error("Не удалось сохранить изменения схемы базы данных.");
        }
    } catch (...) {
        query.finish();
        if (!database.rollback()) {
            throw std::runtime_error("Не удалось откатить транзакцию обновления базы данных.");
        }
        throw;
    }
}
