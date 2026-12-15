#pragma once

#include "server/api/service.h"
#include <QHttpHeaders>
#include <QUrlQuery>
#include <functional>
#include <variant>

namespace Web {
struct HttpInput {
    QByteArray host;
    QHttpHeaders headers;
    QString path;
    QUrlQuery query;
    QByteArray body;
    bool get;
    bool post;
    QString client;
    QByteArray cookie;
};

using Route = std::variant<Response, Request>;
Route route(const HttpInput &input);
QHttpHeaders responseHeaders(const Response &response);
void process(ServerStore &store, const Request &request, std::function<void(Response)> reply);
}
