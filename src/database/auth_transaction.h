#pragma once

#include "core/reports.h"

#include <functional>

#include <QSqlQuery>
#include <QVariant>

class Database;

// Внутренние данные для проверки полномочий. В интерфейс передаётся только UserProfile.
struct Account
{
    qint64 id;
    UserProfile profile;
    QString hash;
    QString stamp;
    int failures;
};

class AuthTransaction final
{
public:
    explicit AuthTransaction(Database &database);
    ~AuthTransaction();
    Q_DISABLE_COPY_MOVE(AuthTransaction)
    void commit();

    std::optional<Account> find(const QString &username) const;
    std::optional<Account> find(qint64 id) const;
    Account insertFirstAdmin(const QString &username, const QString &hash, qint64 time);
    Account insertUser(const QString &username, const QString &hash, qint64 time);
    void clearExpiredLocks(qint64 time);
    bool rateLimited(qint64 time) const;
    void recordRateLimit(qint64 time);
    Overview overview() const;
    void visitReport(const ReportQuery &filter, qint64 actor, qint64 offset, int limit,
                     const std::function<void(const QStringList &)> &consume) const;
    void recordSuccess(qint64 id, qint64 time);
    void recordFailure(qint64 id, int failures, std::optional<qint64> until);
    void logAttempt(const Account *user, const QString &name, bool success,
                    const QString &reason, qint64 time);
    void audit(const Account *actor, const Account *target, const QString &type,
               const QString &description, qint64 time);
    Account updatePassword(qint64 id, const QString &hash);
    bool lastAdmin(qint64 id) const;
    void setDisabled(qint64 id, bool disabled);
    void remove(qint64 id);
    QList<UserProfile> users(const UserFilter &filter) const;
    QList<LoginAttempt> history(qint64 id) const;
    QList<AuditEvent> events() const;

private:
    Account savedAccount(qint64 id) const;
    QSqlQuery execute(const QString &sql, const QVariantList &values = {},
                      bool forwardOnly = false) const;
    QSqlDatabase &db_;
    bool active_ = true;
};
