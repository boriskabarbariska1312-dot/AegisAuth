#include <drogon/HttpAppFramework.h>

#include "core/app_storage.h"
#include "security/auth_policy.h"
#include "database/server_store.h"
#include "server/cloud/diagnostics.h"
#include "server/cloud/proxy.h"
#include "server/cloud/recovery.h"
#include "server/http/protocol.h"
#include "server/owner.h"
#include "server/sessions/sessions.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QMutex>
#include <QScopeGuard>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTimer>
#include <chrono>
#include <csignal>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

namespace {
volatile sig_atomic_t stopping = 0;
void stop(int) { stopping = 1; }

std::unique_ptr<ServerStore> openStore(bool recovery)
{
    auto password = qgetenv("AEGIS_INIT_PASSWORD");
    const auto wipe = qScopeGuard([&] { sodium_memzero(password.data(), password.size()); });
    qunsetenv("AEGIS_INIT_PASSWORD");
    const auto name = qEnvironmentVariable("AEGIS_INIT_OWNER");
    const auto data = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    const auto config = QStandardPaths::writableLocation(QStandardPaths::AppConfigLocation);
    const auto database = data + "/server.sqlite3";
    const auto pepper = config + "/pepper.key";
    const bool hasDatabase = storageFileExists(database);
    const bool hasPepper = storageFileExists(pepper);
    if (!recovery && hasDatabase != hasPepper)
        throw std::runtime_error("Неполное хранилище. Восстановите базу и исходный Pepper.");
    // Не создаём даже пустые файлы при ошибочной первичной конфигурации.
    const bool initialize = recovery || !hasDatabase;
    if (initialize && (!AuthPolicy::validUsername(name) || !password.isValidUtf8()
                       || !AuthPolicy::validPassword(QString::fromUtf8(password))))
        throw std::runtime_error("Проверьте AEGIS_INIT_OWNER и секрет AEGIS_INIT_PASSWORD.");
    if (recovery)
        prepareEmptyRecovery(database, pepper);
    auto store = std::make_unique<ServerStore>();
    if (initialize) {
        createInitialOwner(*store, name, password);
        qInfo("Владелец создан. Удалите параметры инициализации и перезапустите контейнер.");
    } else if (!password.isEmpty()) {
        qWarning("Настройка завершена ранее. Удалите секрет инициализации.");
    }
    store->requireOwner();
    return store;
}

drogon::HttpResponsePtr encode(const Web::Response &response)
{
    auto out = drogon::HttpResponse::newHttpResponse();
    out->setStatusCode(static_cast<drogon::HttpStatusCode>(response.status));
    out->setContentTypeString(response.type.toStdString());
    for (const auto &[name, value] : Web::responseHeaders(response).toListOfPairs()) {
        if (name.toLower() != "content-type")
            out->addHeader(name.toStdString(), value.toStdString());
    }
    out->addHeader("Strict-Transport-Security", "max-age=86400");
    out->setBody(response.body.toStdString());
    return out;
}

// В журнал попадают только фиксированные метки. Не пишем путь, адрес,
// заголовки, логин, состояние учётной записи и текст исключения.
void logRejection(const char *operation, int status, const char *reason)
{
    using Clock = std::chrono::steady_clock;
    static QMutex mutex;
    static QHash<QByteArray, int> counts;
    static auto start = Clock::now();
    QMutexLocker guard(&mutex);
    if (Clock::now() - start >= std::chrono::minutes(1)) {
        counts.clear();
        start = Clock::now();
    }
    auto &count = counts[reason];
    if (count >= 10)
        return;
    ++count;
    qWarning("request-rejected operation=%s status=%d reason=%s", operation, status, reason);
}

// Drogon принимает запросы в своём цикле событий. Соединение SQL принадлежит
// основному потоку Qt. Ограничение очереди проверяется до передачи задания.
class Gateway final
{
public:
    Gateway(ServerStore &store, const ProxyPolicy &policy) : store_(store), policy_(policy)
    {}

    void handle(const drogon::HttpRequestPtr &req, drogon::AdviceCallback callback)
    {
        const char *operation = req->path() == "/api/register" ? "register"
                              : req->path() == "/api/login" ? "login" : "other";
        auto reject = [&](int status, const char *reason) {
            logRejection(operation, status, reason);
            if (status == 503)
                return callback(encode(Web::error(status, "Сервер занят. Повторите попытку позже.", "busy")));
            if (status == 413 || status == 415)
                return callback(encode(Web::error(status, "Проверьте размер и формат запроса.", "format")));
            callback(encode(Web::error(status, "Не удалось проверить подключение. Откройте исходный HTTPS-адрес.",
                                       "connection")));
        };
        if (!policy_.trusts(QHostAddress(QString::fromStdString(req->peerAddr().toIp()))))
            return reject(403, "proxy_peer");
        const auto &host = policy_.host;
        if (req->getHeader("host") != host.toStdString())
            return reject(403, "host");
        const auto &scheme = req->getHeader("x-forwarded-proto");
        if (scheme == "http" && req->method() == drogon::Get && req->path() == "/"
            && req->query().empty() && !req->bodyLength()) {
            auto redirect = drogon::HttpResponse::newRedirectionResponse(
                "https://" + host.toStdString() + "/", drogon::k308PermanentRedirect);
            redirect->addHeader("Cache-Control", "no-store");
            return callback(redirect);
        }
        if (scheme != "https")
            return reject(403, "scheme");
        if (req->path().size() > 256 || req->query().size() > 2048 || req->bodyLength() > 8192)
            return reject(413, "size");
        if (!req->getHeader("content-encoding").empty())
            return reject(415, "encoding");

        QHttpHeaders headers;
        for (const auto *key : {"host", "origin", "content-type", "x-aegisauth"}) {
            if (req->headers().count(key))
                headers.append(key, QByteArray::fromStdString(req->getHeader(key)));
        }
        QString client;
        if (policy_.useRealIp) {
            const auto ip = QString::fromStdString(req->getHeader("x-real-ip"));
            const QHostAddress addr(ip);
            if (addr.isNull() || ip.contains('%') || ip.contains(','))
                return reject(403, "real_ip");
            client = addr.toString();
        } else {
            client = policy_.clientId(QByteArray::fromStdString(req->getCookie("__Host-AAClient")));
        }
        auto route = Web::route({host, headers, QString::fromStdString(req->path()),
            QUrlQuery(QString::fromStdString(req->query())),
            QByteArray(req->bodyData(), req->bodyLength()), req->method() == drogon::Get,
            req->method() == drogon::Post, client,
            QByteArray::fromStdString(req->getCookie("__Host-AA"))});
        if (auto result = std::get_if<Web::Response>(&route)) {
            if (result->status >= 400)
                logRejection(operation, result->status, result->code ? result->code : "protocol");
            auto response = encode(*result);
            if (client.isEmpty() && req->path() == "/" && result->status == 200) {
                response->addHeader("Set-Cookie", "__Host-AAClient=" + policy_.newClient().toStdString()
                                    + "; Secure; HttpOnly; SameSite=Strict; Path=/");
            }
            return callback(response);
        }
        if (client.isEmpty()) {
            logRejection(operation, 403, req->getCookie("__Host-AAClient").empty()
                                             ? "client_missing" : "client_invalid");
            return callback(encode(Web::error(403, "Разрешите cookie для сайта и обновите страницу.",
                                              "browser")));
        }
        auto job = std::get<Web::Request>(std::move(route));
        // Резерв очереди зависит только от операции. Имя ещё не подтверждено.
        if (!reserve(client, job.action == "login"))
            return reject(503, "queue");
        QMetaObject::invokeMethod(QCoreApplication::instance(), [this, job, callback, operation] {
            Web::process(store_, job, [this, callback, operation, client = job.ip](Web::Response result) {
                if (result.status >= 400 && (result.status != 401 || QByteArrayView(operation) == "login"))
                    logRejection(operation, result.status, result.code ? result.code : "application");
                callback(encode(result));
                QMutexLocker guard(&mutex_);
                --total_;
                if (!--pending_[client])
                    pending_.remove(client);
            });
        }, Qt::QueuedConnection);
    }

private:
    bool reserve(const QString &client, bool login)
    {
        QMutexLocker guard(&mutex_);
        if (total_ >= (login ? 16 : 14) || pending_.value(client) >= 4)
            return false;
        ++pending_[client];
        ++total_;
        return true;
    }
    ServerStore &store_;
    const ProxyPolicy &policy_;
    QMutex mutex_;
    QHash<QString, int> pending_;
    int total_ = 0;
};

int serve(QCoreApplication &app)
{
    const auto port = qEnvironmentVariable("AEGIS_PORT", "8080").toUShort();
    if (!port)
        throw std::runtime_error("Проверьте AEGIS_PORT.");
    QTemporaryDir scratch;
    if (!scratch.isValid())
        throw std::runtime_error("Не удалось подготовить временный каталог HTTP.");
    auto &server = drogon::app();
    server.disableSigtermHandling().setThreadNum(1).setMaxConnectionNum(128)
        .setMaxConnectionNumPerIP(96).setIdleConnectionTimeout(10)
        .setKeepaliveRequestsNumber(64).setPipeliningRequestsNumber(2)
        .setClientMaxBodySize(8192).setClientMaxMemoryBodySize(8192)
        .enableCompressedRequest(false).enableGzip(false).enableBrotli(false)
        .setDocumentRoot("/app/empty").setUploadPath(scratch.path().toStdString())
        .setImplicitPageEnable(false).enableServerHeader(false)
        .addListener(qgetenv("AEGIS_CONTAINER") == "1" ? "0.0.0.0" : "127.0.0.1", port);
    std::signal(SIGTERM, stop);
    std::signal(SIGINT, stop);
    QTimer shutdown;
    QObject::connect(&shutdown, &QTimer::timeout, &app, [&] {
        if (stopping && server.isRunning())
            server.quit();
    });
    shutdown.start(100);
    std::thread network([&] {
        server.run();
        QMetaObject::invokeMethod(&app, &QCoreApplication::quit, Qt::QueuedConnection);
    });
    app.exec();
    network.join();
    return stopping ? 0 : 1;
}
}

int main(int argc, char **argv)
{
    ::umask(0077);
    QCoreApplication app(argc, argv);
    app.setApplicationName("AegisAuthCloud");
    try {
        if (geteuid() == 0)
            throw std::runtime_error("Требуется непривилегированный пользователь.");
        const auto diagnostics = qgetenv("AEGIS_PROXY_DIAGNOSTICS");
        const auto recovery = qgetenv("AEGIS_RECOVER_EMPTY");
        if ((!recovery.isEmpty() && recovery != "0" && recovery != "1")
            || (recovery == "1" && diagnostics == "1"))
            throw std::runtime_error("AEGIS_RECOVER_EMPTY принимает 0 или 1 и несовместим с диагностикой.");
        if (diagnostics == "1") {
            qunsetenv("AEGIS_INIT_PASSWORD");
            qunsetenv("AEGIS_INIT_OWNER");
            registerProxyDiagnostics();
            return serve(app);
        }
        if (!diagnostics.isEmpty() && diagnostics != "0")
            throw std::runtime_error("AEGIS_PROXY_DIAGNOSTICS принимает 0 или 1.");
        if (sodium_init() < 0)
            throw std::runtime_error("Ошибка инициализации Libsodium.");
        if (recovery == "1") {
            StorageLock lock;
            openStore(true);
            qInfo("Восстановление завершено без запуска HTTP. Удалите AEGIS_RECOVER_EMPTY.");
            return 0;
        }
        const ProxyPolicy policy;
        StorageLock lock;
        auto store = openStore(false);
        Gateway gateway(*store, policy);
        auto cleanup = [&] {
            const auto now = QDateTime::currentSecsSinceEpoch();
            ServerTransaction tx(*store);
            Web::purge(*store, now);
            Web::rotateLogs(*store, now);
            tx.commit();
        };
        cleanup();
        QTimer maintenance;
        QObject::connect(&maintenance, &QTimer::timeout, &app, [&] {
            try { cleanup(); }
            catch (const std::exception &) { qWarning("Сбой очистки записей."); }
        });
        maintenance.start(60000);

        drogon::app().setLogLevel(trantor::Logger::kError)
            .registerPreRoutingAdvice([&](const drogon::HttpRequestPtr &req,
                                           drogon::AdviceCallback &&reply,
                                           drogon::AdviceChainCallback &&) {
                gateway.handle(req, std::move(reply));
            });
        return serve(app);
    } catch (const std::exception &e) {
        QTextStream(stderr) << e.what() << Qt::endl;
        return 1;
    }
}
