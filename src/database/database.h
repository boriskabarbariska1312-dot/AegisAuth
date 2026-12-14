#pragma once

#include <QSqlDatabase>

class Database final
{
public:
    explicit Database(const QString &directory);
    ~Database();
    Q_DISABLE_COPY_MOVE(Database)

    [[nodiscard]] bool hasUsers() const;
    void insertUser(const QString &username, const QString &passwordHash);

private:
    void close();

    QSqlDatabase database_;
};
