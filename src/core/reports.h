#pragma once

#include "core/auth_types.h"

#include <QMap>
#include <QStringList>

struct Overview
{
    qint64 users, disabled, locked, successes, failures;
};

enum class ReportKind { History, Users, Audit };
enum class ReportFormat { Csv, Json };
enum class AccountState { Any, Active, Disabled, Locked };

struct ReportQuery
{
    ReportKind kind = ReportKind::History;
    QString search;
    std::optional<Role> role;
    AccountState state = AccountState::Any;
    QString eventType;
    std::optional<qint64> from;
    std::optional<qint64> until;
    int sortColumn = 0;
    bool descending = true;
};

struct ReportPage
{
    static constexpr int size = 25;
    QList<QStringList> rows;
    bool hasNext = false;
};

namespace Reports {
QByteArray csvLine(const QStringList &row);
QStringList columns(ReportKind kind);
const QMap<QString, QString> &eventNames();
QString dateTime(qint64 seconds);
QString roleName(Role role);
QString reasonName(const QString &reason);
}
