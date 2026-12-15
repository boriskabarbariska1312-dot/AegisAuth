#pragma once

#include "database/database.h"
#include "crypto/password_hasher.h"

#include <QSqlQuery>
#include <QVariant>

class ServerStore final
{
    friend class ServerTransaction;
    Database database_;

public:
    ServerStore();
    static void checkEmptyInitialization(const QString &path);
    void requireOwner();
    QSqlQuery run(const QString &sql, const QVariantList &values = {});
    QVariant scalar(const QString &sql, const QVariantList &values = {});
    static bool next(QSqlQuery &query);
    void audit(qint64 now, const QString &event, const QString &actor = {},
               const QString &target = {});

    PasswordHasher passwords;
};

class ServerTransaction final
{
public:
    explicit ServerTransaction(ServerStore &store);
    ~ServerTransaction();
    Q_DISABLE_COPY_MOVE(ServerTransaction)
    void commit();

private:
    QSqlDatabase &db_;
    bool active_ = true;
};
