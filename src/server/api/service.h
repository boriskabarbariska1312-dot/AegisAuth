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
    const char *code = nullptr;
    QByteArray body;
    QByteArray token;
    QByteArray download;
    QByteArray type = "application/json; charset=utf-8";

    explicit Response(QJsonObject value = {{"ok", true}}, int code = 200)
        : status(code), body(QJsonDocument(value).toJson(QJsonDocument::Compact)) {}
};

inline Response error(int status, const QString &message, const char *code = nullptr)
{
    QJsonObject fields{{"error", message}};
    if (code)
        fields.insert("code", QString::fromLatin1(code));
    Response result(fields, status);
    result.code = code;
    return result;
}

Response execute(ServerStore &db, const Request &request, qint64 now);
Response report(ServerStore &db, const Actor &actor, const Request &request, qint64 now);
}
