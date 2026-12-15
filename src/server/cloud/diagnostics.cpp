#include "server/cloud/diagnostics.h"
#include "server/cloud/proxy.h"

#include <drogon/HttpAppFramework.h>
#include <arpa/inet.h>
#include <chrono>
#include <deque>

namespace {
const char *loggedScheme(const std::string &value)
{
    if (value.empty())
        return "missing";
    return value == "http" || value == "https" ? value.c_str() : "invalid";
}

const char *loggedAddress(const std::string &value)
{
    if (value.empty())
        return "missing";
    // Не копируем в журнал произвольный текст, списки адресов и IPv6 zone ID.
    in_addr v4{};
    in6_addr v6{};
    if (value.size() < INET6_ADDRSTRLEN && value.find('\0') == std::string::npos
        && (inet_pton(AF_INET, value.c_str(), &v4) == 1 || inet_pton(AF_INET6, value.c_str(), &v6) == 1))
        return value.c_str();
    return "invalid";
}
}

void registerProxyDiagnostics()
{
    using Clock = std::chrono::steady_clock;
    const auto host = ProxyPolicy::configuredHost().toStdString();
    // Один поток Drogon. Общее скользящее окно нельзя обойти сменой заголовков.
    drogon::app().setLogLevel(trantor::Logger::kFatal).registerSyncAdvice(
        [host, accepted = std::deque<Clock::time_point>{}](const drogon::HttpRequestPtr &req) mutable {
            auto out = drogon::HttpResponse::newHttpResponse();
            out->addHeader("Cache-Control", "no-store");
            out->addHeader("X-Content-Type-Options", "nosniff");
            if (req->method() != drogon::Get || req->isHead() || req->path() != "/__proxy/health"
                || !req->query().empty() || req->bodyLength() || req->getHeader("host") != host) {
                out->setStatusCode(drogon::k404NotFound);
                return out;
            }

            const auto now = Clock::now();
            while (!accepted.empty() && now - accepted.front() >= std::chrono::seconds(60))
                accepted.pop_front();
            if (accepted.size() >= 12) {
                out->setStatusCode(drogon::k429TooManyRequests);
                out->addHeader("Retry-After", "60");
                return out;
            }
            accepted.push_back(now);
            qInfo("proxy-diagnostics peer=%s Host=%s X-Forwarded-Proto=%s X-Real-IP=%s",
                  req->peerAddr().toIp().c_str(), host.c_str(),
                  loggedScheme(req->getHeader("x-forwarded-proto")),
                  loggedAddress(req->getHeader("x-real-ip")));
            out->setStatusCode(drogon::k200OK);
            out->setContentTypeCode(drogon::CT_APPLICATION_JSON);
            out->setBody(R"({"ok":true})");
            return out;
        });
    qInfo("Диагностика прокси включена. Аутентификация и хранилище отключены.");
}
