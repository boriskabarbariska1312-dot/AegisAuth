#include "database/auth_transaction.h"

#include <QSqlError>

namespace {
QString eventLabel(QVariantList &values)
{
    QString expression = "CASE event_type";
    const auto &names = Reports::eventNames();
    for (auto it = names.cbegin(); it != names.cend(); ++it) {
        expression += " WHEN ? THEN ?";
        values << it.key() << it.value();
    }
    return expression + " ELSE 'Другое событие' END";
}

QString userSelection(const ReportQuery &filter, QVariantList &values)
{
    QString sql = "SELECT username, CASE role WHEN 'admin' THEN 'Администратор' ELSE 'Пользователь' END, "
                  "CASE WHEN is_disabled THEN 'Отключён' WHEN locked_until IS NOT NULL "
                  "THEN 'Заблокирован' ELSE 'Активен' END, created_at, last_login_at FROM users WHERE 1";
    if (!filter.search.isEmpty()) {
        sql += " AND instr(lower(username),lower(?)) > 0";
        values << filter.search;
    }
    if (filter.role) {
        sql += " AND role=?";
        values << (*filter.role == Role::Admin ? "admin" : "user");
    }
    switch (filter.state) {
    case AccountState::Disabled: sql += " AND is_disabled=1"; break;
    case AccountState::Locked: sql += " AND locked_until IS NOT NULL"; break;
    case AccountState::Active: sql += " AND is_disabled=0 AND locked_until IS NULL"; break;
    case AccountState::Any: break;
    }
    return sql;
}

QString auditSelection(const ReportQuery &filter, QVariantList &values)
{
    QString sql = "SELECT created_at, " + eventLabel(values)
                  + ", actor_name, target_name, description FROM audit_log WHERE 1";
    if (!filter.eventType.isEmpty()) {
        sql += " AND event_type=?";
        values << filter.eventType;
    }
    if (filter.from) {
        sql += " AND created_at>=?";
        values << *filter.from;
    }
    if (filter.until) {
        sql += " AND created_at<?";
        values << *filter.until;
    }
    return sql;
}

QStringList displayRow(ReportKind kind, const QSqlQuery &query)
{
    auto text = [&](int column) {
        return query.value(column).isNull() ? QStringLiteral("—") : query.value(column).toString();
    };
    auto date = [&](int column) {
        return query.value(column).isNull() ? QStringLiteral("—")
                                            : Reports::dateTime(query.value(column).toLongLong());
    };
    if (kind == ReportKind::Users) {
        return {text(0), text(1), text(2), date(3), date(4)};
    }
    if (kind == ReportKind::History) {
        return {date(0), query.value(1).toBool() ? "Успешно" : "Отказ", Reports::reasonName(text(2))};
    }
    QString description = text(4);
    const QString oldPrefix = QStringLiteral("Вход отклонён. Причина — ");
    if (description.startsWith(oldPrefix)) {
        description = Reports::reasonName(description.mid(oldPrefix.size()));
    }
    return {date(0), text(1), text(2), text(3), description};
}
}

void AuthTransaction::visitReport(const ReportQuery &filter, qint64 actor, qint64 offset, int limit,
                                  const std::function<void(const QStringList &)> &consume) const
{
    const auto columns = Reports::columns(filter.kind);
    if (filter.sortColumn < 0 || filter.sortColumn >= columns.size() || filter.search.size() > 128
        || (filter.from && filter.until && *filter.from >= *filter.until)) {
        throw AuthError("Проверьте параметры отчёта и диапазон дат.");
    }

    QString sql;
    QVariantList values;
    switch (filter.kind) {
    case ReportKind::History:
        sql = "SELECT created_at, success, reason FROM login_attempts WHERE user_id=?";
        values << actor;
        break;
    case ReportKind::Users:
        sql = userSelection(filter, values);
        break;
    case ReportKind::Audit:
        sql = auditSelection(filter, values);
        break;
    }
    const QString direction = filter.descending ? " DESC" : " ASC";
    sql += " ORDER BY " + QString::number(filter.sortColumn + 1) + " COLLATE NOCASE"
           + direction + ", id" + direction;

    // Для поиска по русским надписям сравниваем строки средствами Qt. В SQLite lower() ограничен ASCII.
    const bool searchAudit = filter.kind == ReportKind::Audit && !filter.search.isEmpty();
    if (!searchAudit && limit > 0) {
        sql += " LIMIT ? OFFSET ?";
        values << limit << offset;
    }
    auto query = execute(sql, values, true);
    int sent = 0;
    while (query.next()) {
        const auto row = displayRow(filter.kind, query);
        if (searchAudit) {
            if (!row.join(' ').contains(filter.search, Qt::CaseInsensitive)) {
                continue;
            }
            if (offset > 0) {
                --offset;
                continue;
            }
        }
        consume(row);
        if (limit > 0 && ++sent == limit) {
            break;
        }
    }
    if (query.lastError().isValid()) {
        throw std::runtime_error("Не удалось прочитать данные отчёта.");
    }
}
