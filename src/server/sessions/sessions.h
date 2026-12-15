#pragma once
#include <QByteArray>
#include <QString>
#include <optional>

class ServerStore;

namespace Web {
struct Actor
{
    qint64 id;
    QString username;
    QString role;
    qint64 created;
};

QByteArray secret();
QByteArray digest(const QByteArray &value);
void rotateLogs(ServerStore &store, qint64 now);
void purge(ServerStore &store, qint64 now);
QByteArray issue(ServerStore &store, qint64 id, qint64 now);
std::optional<Actor> authenticate(ServerStore &store, const QByteArray &cookie, qint64 now,
                                  bool touch = true);
}
