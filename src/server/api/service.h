#pragma once

#include <QJsonObject>
#include <QJsonDocument>

class ServerStore;
namespace Web {
struct Actor;

struct Request {
    QString action;
    QJsonObject fields;
    QByteArray cookie;
    QString ip;
    bool exporting = false;
};

struct Response {
    int status;
    QByteArray body;
    QByteArray token;
    QByteArray download;
    QByteArray type = "application/json; charset=utf-8";

    explicit Response(QJsonObject value = {{"ok", true}}, int code = 200)
        : status(code), body(QJsonDocument(value).toJson(QJsonDocument::Compact)) {}
};

inline Response error(int status, const QString &message)
{
    return Response({{"error", message}}, status);
}

Response execute(ServerStore &db, const Request &request, qint64 now);
Response report(ServerStore &db, const Actor &actor, const Request &request, qint64 now);
}
