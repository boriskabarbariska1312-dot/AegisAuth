#pragma once

#include <QAbstractHttpServer>
#include <QHttpServerResponder>
#include <QThread>
#include <QHash>

class ServerStore;

class Https final : public QAbstractHttpServer
{
public:
    Https(const QString &ip, quint16 port, const QString &directory);
    ~Https() override;

private:
    bool handleRequest(const QHttpServerRequest &, QHttpServerResponder &) override;
    void missingHandler(const QHttpServerRequest &, QHttpServerResponder &) override;
    QByteArray host_;
    int connections_ = 0;
    QThread thread_;
    QObject *worker_ = nullptr;
    std::unique_ptr<ServerStore> store_;
    QHash<QString, int> pending_;
    int total_ = 0;
};
