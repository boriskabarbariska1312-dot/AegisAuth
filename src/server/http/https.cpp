#include "server/http/https.h"

#include "database/server_store.h"
#include "server/api/service.h"
#include "server/sessions/sessions.h"

#include <QDateTime>
#include <QFile>
#include <QHttpServerRequest>
#include <QProcess>
#include <QScopeGuard>
#include <QSslKey>
#include <QSslServer>
#include <QTimer>

#include <sodium.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
QByteArray readPrivate(const QString &path)
{
    struct stat st {};
    QFile file(path);
    if (::lstat(QFile::encodeName(path).constData(), &st) || !S_ISREG(st.st_mode)
        || st.st_uid != ::geteuid() || st.st_nlink != 1 || (st.st_mode & 07777) != 0600
        || st.st_size > 16384 || !file.open(QIODevice::ReadOnly))
        throw std::runtime_error("Проверьте файлы TLS, владельца и права 0600.");
    return file.readAll();
}

QByteArray openssl(const QStringList &args, const QByteArray &input)
{
    QProcess process;
    process.start("openssl", args);
    if (!process.waitForStarted() || process.write(input) != input.size())
        throw std::runtime_error("Не удалось запустить проверку OpenSSL.");
    process.closeWriteChannel();
    if (!process.waitForFinished(5000) || process.exitStatus() != QProcess::NormalExit
        || process.exitCode() != 0)
        throw std::runtime_error("Проверьте ключ, цепочку доверия, срок действия сертификата и IP.");
    return process.readAllStandardOutput();
}

QSslConfiguration configurationFor(const QString &dir, const QString &ip)
{
    if (!QSslSocket::supportsSsl())
        throw std::runtime_error("Нет поддержки TLS.");
    const auto ca = dir + "/ca.crt";
    readPrivate(ca);
    const auto pem = readPrivate(dir + "/server.crt");
    const QSslCertificate cert(pem);
    openssl({"verify", "-trusted", ca, "-purpose", "sslserver", "-verify_ip", ip}, pem);
    auto bytes = readPrivate(dir + "/server.key");
    const auto wipe = qScopeGuard([&] { sodium_memzero(bytes.data(), bytes.size()); });
    const QSslKey key(bytes, QSsl::Rsa);
    openssl({"pkey", "-check", "-noout", "-passin", "pass:"}, bytes);
    if (cert.isNull() || key.isNull()
        || openssl({"pkey", "-pubout", "-passin", "pass:"}, bytes).trimmed()
             != cert.publicKey().toPem().trimmed())
        throw std::runtime_error("Сертификат и закрытый ключ RSA не соответствуют друг другу.");
    auto config = QSslConfiguration::defaultConfiguration();
    config.setProtocol(QSsl::TlsV1_2OrLater);
    config.setLocalCertificate(cert);
    config.setPrivateKey(key);
    return config;
}

void send(QHttpServerResponder &responder, int status, const QByteArray &data,
          const QByteArray &type = "application/json; charset=utf-8",
          const QByteArray &cookie = {}, const QByteArray &download = {})
{
    QHttpHeaders headers;
    headers.append("Content-Type", type);
    headers.append("Cache-Control", "no-store");
    headers.append("X-Content-Type-Options", "nosniff");
    headers.append("Referrer-Policy", "no-referrer");
    headers.append("X-Frame-Options", "DENY");
    headers.append("Content-Security-Policy", "default-src 'self'; base-uri 'none'; "
                   "object-src 'none'; frame-ancestors 'none'; form-action 'self'");
    if (!cookie.isEmpty())
        headers.append("Set-Cookie", "__Host-AA=" + cookie + "; Path=/; Secure; HttpOnly; SameSite=Strict");
    if (!download.isEmpty())
        headers.append("Content-Disposition", "attachment; filename=" + download);
    responder.write(data, headers, static_cast<QHttpServerResponder::StatusCode>(status));
}
}

Https::Https(const QString &ip, quint16 port, const QString &directory)
{
    const QHostAddress address(ip);
    if (address.protocol() != QAbstractSocket::IPv4Protocol || address.toString() != ip
        || !(address.isLoopback() || address.isPrivateUse()))
        throw std::runtime_error("Укажите IPv4 локальной сети или 127.0.0.1.");
    host_ = ip.toLatin1();
    if (port != 443)
        host_ += ':' + QByteArray::number(port);

    auto *listener = new QSslServer(this);
    listener->setSslConfiguration(configurationFor(directory, ip));
    listener->setHandshakeTimeout(5000);
    listener->setMaxPendingConnections(32);
    connect(listener, &QSslServer::startedEncryptionHandshake, this, [this](QSslSocket *socket) {
        if (connections_ >= 64) {
            socket->abort();
            return;
        }
        ++connections_;
        connect(socket, &QObject::destroyed, this, [this] { --connections_; });
        socket->setReadBufferSize(32768);
        QTimer::singleShot(30000, socket, &QSslSocket::abort);
        // Ограничиваем и незавершённые запросы до передачи тела обработчику Qt.
        connect(socket, &QSslSocket::readyRead, socket, [socket, budget = qint64(65536)]() mutable {
            budget -= socket->bytesAvailable();
            if (budget < 0)
                socket->abort();
        });
    });
    QHttpServerConfiguration config;
    config.setKeepAliveTimeout(std::chrono::seconds(10));
    config.setRateLimitPerSecond(40);
    setConfiguration(config);
    if (!listener->listen(address, port) || !bind(listener))
        throw std::runtime_error("Не удалось открыть HTTPS. Проверьте адрес и порт.");
    worker_ = new QObject;
    worker_->moveToThread(&thread_);
    connect(&thread_, &QThread::finished, worker_, &QObject::deleteLater);
    connect(&thread_, &QThread::finished, worker_, [this] { store_.reset(); }, Qt::DirectConnection);
    thread_.start();
    std::exception_ptr failure;
    QMetaObject::invokeMethod(worker_, [this, &failure] {
        try {
            store_ = std::make_unique<ServerStore>();
            store_->requireOwner();
            const auto cleanup = [this] {
                ServerTransaction tx(*store_);
                Web::purge(*store_, QDateTime::currentSecsSinceEpoch());
                tx.commit();
            };
            cleanup();
            auto *timer = new QTimer(worker_);
            connect(timer, &QTimer::timeout, worker_, [cleanup] {
                try {
                    cleanup();
                } catch (const std::exception &) {
                    qWarning("Не удалось очистить истёкшие записи.");
                }
            });
            timer->start(60000);
        } catch (...) {
            store_.reset();
            failure = std::current_exception();
        }
    }, Qt::BlockingQueuedConnection);
    if (failure) {
        thread_.quit();
        thread_.wait();
        std::rethrow_exception(failure);
    }
}

Https::~Https()
{
    for (auto *listener : servers())
        listener->close();
    thread_.quit();
    thread_.wait();
}

namespace {
QByteArray sessionCookie(const QHttpHeaders &headers)
{
    QByteArray cookie;
    for (const auto &header : headers.values("cookie")) {
        for (auto pair : header.split(';')) {
            pair = pair.trimmed();
            if (pair.startsWith("__Host-AA=")) {
                if (!cookie.isNull())
                    return {};
                cookie = pair.mid(10);
            }
        }
    }
    return cookie;
}

bool resource(const QString &path, QHttpServerResponder &responder)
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
        return false;
    QFile file(path.startsWith("/icons/") ? ":" + path : ":/web" + (path == "/" ? "/index.html" : path));
    if (!file.open(QIODevice::ReadOnly))
        return false;
    send(responder, 200, file.readAll(), assets.value(path));
    return true;
}
}

bool Https::handleRequest(const QHttpServerRequest &request, QHttpServerResponder &responder)
{
    const auto &headers = request.headers();
    const bool origin = headers.values("origin") == QList<QByteArray>{"https://" + host_};
    const auto path = request.url().path();
    const bool get = request.method() == QHttpServerRequest::Method::Get;
    const bool post = request.method() == QHttpServerRequest::Method::Post;
    auto reject = [&](int status, const QString &message) {
        send(responder, status, Web::error(status, message).body);
        return true;
    };
    if (headers.values("host") != QList<QByteArray>{host_} || (headers.contains("origin") && !origin))
        return reject(403, "Источник запрещён.");
    if (request.body().size() > 8192)
        return reject(413, "Слишком большой запрос.");
    if (get && !request.body().isEmpty())
        return reject(400, "Лишнее тело запроса.");
    if (get && resource(path, responder))
        return true;
    if (!path.startsWith("/api/"))
        return false;
    static const QStringList reads = {"me", "overview", "health", "history", "users", "audit", "invitations"};
    static const QStringList writes = {
        "register", "login", "logout", "password", "users/disable", "users/enable",
        "users/delete", "users/demote", "invitations/create", "invitations/revoke",
        "invitations/activate", "export/history", "export/users", "export/audit"
    };
    QString action = path.mid(5);
    if (!reads.contains(action) && !writes.contains(action))
        return false;
    if (!(get && reads.contains(action)) && !(post && writes.contains(action)))
        return reject(405, "Метод не поддерживается.");
    const bool exporting = action.startsWith("export/");
    if (exporting)
        action.remove(0, 7);
    QJsonObject fields;
    if (post) {
        if (!origin || headers.values("x-aegisauth") != QList<QByteArray>{"1"})
            return reject(403, "Проверьте источник запроса.");
        if (headers.values("content-type").size() != 1 ||
            request.value("content-type").split(';').first().trimmed().toLower() != "application/json")
            return reject(415, "Требуется JSON.");
        const auto json = QJsonDocument::fromJson(request.body());
        if (!json.isObject() || request.url().hasQuery())
            return reject(400, "Некорректный запрос.");
        fields = json.object();
        if (action == "logout" && !fields.isEmpty())
            return reject(400, "Лишние поля.");
    } else {
        for (const auto &[key, value] : request.query().queryItems(QUrl::FullyDecoded)) {
            if (fields.contains(key) || action == "me" || action == "overview" || action == "health")
                return reject(400, "Лишние параметры.");
            fields.insert(key, value);
        }
    }
    if (action == "health") {
        send(responder, 200, R"({"ok":true})");
        return true;
    }

    const auto ip = request.remoteAddress().toString();
    if (total_ >= 16 || pending_.value(ip) >= 4)
        return reject(503, "Сервер занят. Повторите позже.");
    ++total_;
    ++pending_[ip];
    Web::Request job{action, fields, sessionCookie(headers), ip, exporting};
    auto reply = std::make_shared<QHttpServerResponder>(std::move(responder));
    QMetaObject::invokeMethod(worker_, [this, job, reply] {
        Web::Response response;
        try {
            response = Web::execute(*store_, job, QDateTime::currentSecsSinceEpoch());
        } catch (const std::exception &) {
            response = Web::error(500, "Операция не выполнена. Обратитесь к владельцу.");
        }
        QMetaObject::invokeMethod(this, [this, response, reply, ip = job.ip, action = job.action] {
            --total_;
            if (!--pending_[ip])
                pending_.remove(ip);
            auto cookie = response.token;
            if (response.status == 200 && (action == "logout" || action == "password"
                                          || action == "invitations/activate"))
                cookie = "deleted; Max-Age=0";
            send(*reply, response.status, response.body,
                 response.download.endsWith(".csv") ? "text/csv; charset=utf-8" : "application/json; charset=utf-8",
                 cookie, response.download);
        }, Qt::QueuedConnection);
    }, Qt::QueuedConnection);
    return true;
}

void Https::missingHandler(const QHttpServerRequest &, QHttpServerResponder &responder)
{
    send(responder, 404, R"({"error":"Ресурс не найден"})");
}
