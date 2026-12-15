#pragma once

#include <QSqlDatabase>

class Database final
{
public:
    explicit Database(const QString &directory);
    ~Database();
    Q_DISABLE_COPY_MOVE(Database)

    [[nodiscard]] bool hasUsers() const;

private:
    friend class AuthTransaction;
    friend class ServerStore;
    friend class ServerTransaction;
    Database(const QString &directory, const QString &filename, void (*migrate)(QSqlDatabase &));
    void close();

    QSqlDatabase database_;
};
