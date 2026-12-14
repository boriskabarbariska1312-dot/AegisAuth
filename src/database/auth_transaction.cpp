#include "database/auth_transaction.h"
#include "database/database.h"
#include "security/auth_policy.h"

#include <QSqlError>

namespace {
bool nextRow(QSqlQuery &query)
{
    if (query.next()) {
        return true;
    }
    if (query.lastError().isValid()) {
        throw std::runtime_error("Ошибка чтения результата SQLite.");
    }
    return false;
}

std::optional<qint64> timestamp(const QVariant &value)
{
    return value.isNull() ? std::nullopt : std::optional(value.toLongLong());
}

const QString profileColumns = QStringLiteral(
    "username, role, is_disabled, created_at, last_login_at, locked_until");
const QString accountSelect = "SELECT " + profileColumns
                              + ", id, password_hash, session_stamp, failed_attempts FROM users WHERE ";

UserProfile readProfile(const QSqlQuery &query)
{
    return {query.value(0).toString(), query.value(1) == "admin" ? Role::Admin : Role::User,
            query.value(2).toBool(), query.value(3).toLongLong(),
            timestamp(query.value(4)), timestamp(query.value(5))};
}

std::optional<Account> readAccount(QSqlQuery query)
{
    if (!nextRow(query)) {
        return std::nullopt;
    }
    return Account{query.value(6).toLongLong(), readProfile(query), query.value(7).toString(),
                   query.value(8).toString(), query.value(9).toInt()};
}

QVariant userId(const Account *user)
{
    return user ? QVariant(user->id) : QVariant();
}
}

AuthTransaction::AuthTransaction(Database &database)
    : db_(database.database_)
{
    execute("BEGIN IMMEDIATE");
}

AuthTransaction::~AuthTransaction()
{
    if (active_ && !db_.rollback()) {
        db_.close();
    }
}

void AuthTransaction::commit()
{
    if (!db_.commit()) {
        throw std::runtime_error("Не удалось сохранить изменения в SQLite.");
    }
    active_ = false;
}

QSqlQuery AuthTransaction::execute(const QString &sql, const QVariantList &values,
                                    bool forwardOnly) const
{
    QSqlQuery query(db_);
    query.setForwardOnly(forwardOnly);
    if (!query.prepare(sql)) {
        throw std::runtime_error("Не удалось подготовить запрос к SQLite.");
    }
    for (const auto &value : values) {
        query.addBindValue(value);
    }
    if (!query.exec()) {
        throw std::runtime_error("Ошибка выполнения операции с базой данных.");
    }
    return query;
}

std::optional<Account> AuthTransaction::find(const QString &username) const
{
    return readAccount(execute(accountSelect + "username = ? COLLATE NOCASE", {username}));
}

std::optional<Account> AuthTransaction::find(qint64 id) const
{
    return readAccount(execute(accountSelect + "id = ?", {id}));
}

Account AuthTransaction::savedAccount(qint64 id) const
{
    const auto account = find(id);
    if (!account) {
        throw std::runtime_error("Не удалось прочитать сохранённую учётную запись.");
    }
    return *account;
}

Account AuthTransaction::insertFirstAdmin(const QString &username, const QString &hash, qint64 time)
{
    auto query = execute("INSERT INTO users(username, password_hash, role, created_at) "
                         "SELECT ?, ?, 'admin', ? WHERE NOT EXISTS (SELECT 1 FROM users)",
                         {username, hash, time});
    if (query.numRowsAffected() != 1) {
        throw AuthError("Первоначальная настройка уже выполнена.");
    }
    return savedAccount(query.lastInsertId().toLongLong());
}

Account AuthTransaction::insertUser(const QString &username, const QString &hash, qint64 time)
{
    auto query = execute("INSERT INTO users(username, password_hash, role, created_at) "
                         "VALUES (?, ?, 'user', ?) ON CONFLICT DO NOTHING", {username, hash, time});
    if (query.numRowsAffected() != 1) {
        throw AuthError("Этот логин уже занят.");
    }
    return savedAccount(query.lastInsertId().toLongLong());
}

void AuthTransaction::clearExpiredLocks(qint64 time)
{
    execute("UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE locked_until <= ?",
            {time});
}

bool AuthTransaction::rateLimited(qint64 time) const
{
    auto query = execute("SELECT 1 FROM login_attempts WHERE created_at > ? "
                         "AND reason <> 'rate_limited' LIMIT 1 OFFSET ?",
                         {time - AuthPolicy::windowSeconds, AuthPolicy::globalLimit - 1});
    return nextRow(query);
}

void AuthTransaction::recordRateLimit(qint64 time)
{
    // Первая запись отмечает начало отказов, вторая объединяет повторы за минуту UTC.
    const auto start = time - time % 60;
    auto rows = execute("SELECT id FROM login_attempts WHERE reason='rate_limited' "
                        "AND created_at >= ? AND created_at < ? ORDER BY created_at, id LIMIT 2",
                        {start, start + 60});
    if (nextRow(rows) && nextRow(rows)) {
        const auto id = rows.value(0);
        rows.finish();
        execute("UPDATE login_attempts SET occurrences=occurrences+1 WHERE id=?", {id});
        return;
    }
    logAttempt(nullptr, "[без привязки]", false, "rate_limited", time);
    audit(nullptr, nullptr, "rate_limited", "Превышен общий лимит входа", time);
}

Overview AuthTransaction::overview() const
{
    auto counts = execute("SELECT count(*), sum(is_disabled), count(locked_until) FROM users");
    auto attempts = execute("SELECT sum(CASE WHEN success=1 THEN occurrences ELSE 0 END), "
                            "sum(CASE WHEN success=0 THEN occurrences ELSE 0 END) FROM login_attempts");
    if (!nextRow(counts) || !nextRow(attempts)) {
        throw std::runtime_error("Не удалось получить показатели.");
    }
    return {counts.value(0).toLongLong(), counts.value(1).toLongLong(), counts.value(2).toLongLong(),
            attempts.value(0).toLongLong(), attempts.value(1).toLongLong()};
}

void AuthTransaction::recordSuccess(qint64 id, qint64 time)
{
    execute("UPDATE users SET last_login_at = ?, failed_attempts = 0, locked_until = NULL "
            "WHERE id = ?", {time, id});
}

void AuthTransaction::recordFailure(qint64 id, int failures, std::optional<qint64> until)
{
    execute("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
            {failures, until ? QVariant(*until) : QVariant(), id});
}

void AuthTransaction::logAttempt(const Account *user, const QString &name, bool success,
                                 const QString &reason, qint64 time)
{
    execute("INSERT INTO login_attempts(user_id, username, success, reason, created_at) "
            "VALUES (?, ?, ?, ?, ?)", {userId(user), name, success, reason, time});
}

void AuthTransaction::audit(const Account *actor, const Account *target, const QString &type,
                            const QString &description, qint64 time)
{
    execute("INSERT INTO audit_log(actor_id, target_id, actor_name, target_name, event_type, "
            "description, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            {userId(actor), userId(target), actor ? actor->profile.username : QString(),
             target ? target->profile.username : QString(), type, description, time});
}

Account AuthTransaction::updatePassword(qint64 id, const QString &hash)
{
    execute("UPDATE users SET password_hash = ? WHERE id = ?", {hash, id});
    return savedAccount(id);
}

bool AuthTransaction::lastAdmin(qint64 id) const
{
    auto query = execute("SELECT 1 FROM users WHERE role = 'admin' AND is_disabled = 0 "
                         "AND id <> ? LIMIT 1", {id});
    return !nextRow(query);
}

void AuthTransaction::setDisabled(qint64 id, bool disabled)
{
    execute("UPDATE users SET is_disabled = ? WHERE id = ?", {disabled, id});
}

void AuthTransaction::remove(qint64 id)
{
    execute("DELETE FROM users WHERE id = ?", {id});
}

QList<UserProfile> AuthTransaction::users(const UserFilter &filter) const
{
    QString sql = "SELECT " + profileColumns + " FROM users WHERE 1";
    QVariantList values;
    if (!filter.search.isEmpty()) {
        sql += " AND instr(lower(username), lower(?)) > 0";
        values << filter.search;
    }
    if (filter.role) {
        sql += " AND role = ?";
        values << (*filter.role == Role::Admin ? "admin" : "user");
    }
    if (filter.disabled) {
        sql += " AND is_disabled = ?";
        values << *filter.disabled;
    }
    auto query = execute(sql + " ORDER BY username COLLATE NOCASE", values);
    QList<UserProfile> result;
    while (nextRow(query)) {
        result.append(readProfile(query));
    }
    return result;
}

QList<LoginAttempt> AuthTransaction::history(qint64 id) const
{
    auto query = execute("SELECT created_at, success, reason FROM login_attempts "
                         "WHERE user_id = ? ORDER BY created_at DESC, id DESC", {id});
    QList<LoginAttempt> result;
    while (nextRow(query)) {
        result.append(LoginAttempt{query.value(0).toLongLong(), query.value(1).toBool(),
                                   query.value(2).toString()});
    }
    return result;
}

QList<AuditEvent> AuthTransaction::events() const
{
    auto query = execute("SELECT created_at, event_type, actor_name, target_name, description "
                         "FROM audit_log ORDER BY created_at DESC, id DESC");
    QList<AuditEvent> result;
    while (nextRow(query)) {
        result.append(AuditEvent{query.value(0).toLongLong(), query.value(1).toString(),
                                 query.value(2).toString(), query.value(3).toString(),
                                 query.value(4).toString()});
    }
    return result;
}
