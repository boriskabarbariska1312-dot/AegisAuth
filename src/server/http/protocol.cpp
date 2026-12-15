#include "server/http/protocol.h"

#include <QDateTime>
#include <QElapsedTimer>
#include <QFile>
#include <QTimer>
#include <optional>

namespace Web {
QHttpHeaders responseHeaders(const Response &response)
{
    const auto &type = response.type;
    const auto &cookie = response.token;
    const auto &download = response.download;
    QHttpHeaders headers;
    headers.append("Content-Type", type);
    headers.append("Cache-Control", "no-store");
    headers.append("X-Content-Type-Options", "nosniff");
    headers.append("Referrer-Policy", "same-origin");
    headers.append("X-Frame-Options", "DENY");
    headers.append("Content-Security-Policy", "default-src 'self'; base-uri 'none'; "
                   "object-src 'none'; frame-ancestors 'none'; form-action 'self'");
    if (response.status == 429)
        headers.append("Retry-After", "60");
    if (!cookie.isEmpty())
        headers.append("Set-Cookie", "__Host-AA=" + cookie + "; Path=/; Secure; HttpOnly; SameSite=Strict");
    if (!download.isEmpty())
        headers.append("Content-Disposition", "attachment; filename=" + download);
    return headers;
}

void process(ServerStore &store, const Request &request, std::function<void(Response)> reply)
{
    const auto &action = request.action;
    QElapsedTimer elapsed;
    elapsed.start();
    Response response;
    try {
        response = execute(store, request, QDateTime::currentSecsSinceEpoch());
    } catch (const std::exception &) {
        response = error(500, "Внутренняя ошибка сервера. Повторите попытку позже.", "internal");
    }
    if (response.status == 200 && (action == "logout" || action == "password"
                                    || action == "invitations/activate"))
        response.token = "deleted; Max-Age=0";
    if (response.download.endsWith(".csv"))
        response.type = "text/csv; charset=utf-8";

    // Общий минимум сглаживает разницу между отказами и между вставкой и
    // дубликатом. Транзакция уже завершена, поток не блокируется.
    const auto remaining = 200 - elapsed.elapsed();
    if ((action == "login" || action == "register") && remaining > 0) {
        QTimer::singleShot(std::chrono::milliseconds(remaining), Qt::PreciseTimer,
                           [reply = std::move(reply), response] { reply(response); });
        return;
    }
    reply(response);
}

namespace {
std::optional<Response> resource(const QString &path)
{
    static const QHash<QString, QByteArray> assets = {
        {"/", "text/html; charset=utf-8"}, {"/css/main.css", "text/css; charset=utf-8"},
        {"/js/app.js", "text/javascript; charset=utf-8"}, {"/icons/shield.svg", "image/svg+xml"},
        {"/icons/app.svg", "image/svg+xml"},
        {"/icons/profile.svg", "image/svg+xml"},
        {"/icons/lock.svg", "image/svg+xml"},
        {"/icons/journal.svg", "image/svg+xml"},
        {"/icons/check.svg", "image/svg+xml"},
        {"/icons/overview.svg", "image/svg+xml"},
        {"/icons/users.svg", "image/svg+xml"},
        {"/icons/history.svg", "image/svg+xml"}
    };
    if (!assets.contains(path))
        return {};
    QFile file(path.startsWith("/icons/") ? ":" + path : ":/web" + (path == "/" ? "/index.html" : path));
    if (!file.open(QIODevice::ReadOnly))
        return {};
    Response result;
    result.body = file.readAll();
    result.type = assets.value(path);
    return result;
}
}

Route route(const HttpInput &input)
{
    const auto &headers = input.headers;
    const auto &path = input.path;
    const bool get = input.get;
    const bool post = input.post;
    const bool origin = headers.values("origin") == QList<QByteArray>{"https://" + input.host};
    if (headers.values("host") != QList<QByteArray>{input.host} || (headers.contains("origin") && !origin))
        return error(403, "Откройте страницу по исходному HTTPS-адресу и повторите попытку.", "origin");
    if (input.body.size() > 8192)
        return error(413, "Слишком большой запрос.");
    if (get && !input.body.isEmpty())
        return error(400, "Лишнее тело запроса.");
    if (get) {
        if (auto asset = resource(path))
            return *asset;
    }
    if (!path.startsWith("/api/"))
        return error(404, "Ресурс не найден.");
    static const QStringList reads = {"me", "overview", "health", "history", "users", "audit", "invitations"};
    static const QStringList writes = {
        "register", "login", "logout", "password", "users/disable", "users/enable",
        "users/delete", "users/demote", "invitations/create", "invitations/revoke",
        "invitations/activate", "export/history", "export/users", "export/audit"
    };
    QString action = path.mid(5);
    if (!reads.contains(action) && !writes.contains(action))
        return error(404, "Ресурс не найден.");
    if (!(get && reads.contains(action)) && !(post && writes.contains(action)))
        return error(405, "Метод не поддерживается.");
    const bool exporting = action.startsWith("export/");
    if (exporting)
        action.remove(0, 7);
    QJsonObject fields;
    if (post) {
        if (!origin)
            return error(403, "Откройте страницу по исходному HTTPS-адресу и повторите попытку.", "origin");
        if (headers.values("x-aegisauth") != QList<QByteArray>{"1"})
            return error(403, "Не удалось проверить запрос. Обновите страницу.", "csrf");
        if (headers.values("content-type").size() != 1 ||
            headers.value("content-type").toByteArray().split(';').first().trimmed().toLower() != "application/json")
            return error(415, "Требуется JSON.");
        const auto json = QJsonDocument::fromJson(input.body);
        if (!json.isObject() || !input.query.isEmpty())
            return error(400, "Некорректный запрос.");
        fields = json.object();
        if (action == "logout" && !fields.isEmpty())
            return error(400, "Лишние поля.");
    } else {
        for (const auto &[key, value] : input.query.queryItems(QUrl::FullyDecoded)) {
            if (fields.contains(key) || action == "me" || action == "overview" || action == "health")
                return error(400, "Лишние параметры.");
            fields.insert(key, value);
        }
    }
    if (action == "health")
        return Response();
    return Request{action, fields, input.cookie, input.client, exporting};
}
}
