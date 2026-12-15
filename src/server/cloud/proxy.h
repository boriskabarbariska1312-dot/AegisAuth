#pragma once

#include <QHostAddress>
#include <QList>

class ProxyPolicy final
{
public:
    ProxyPolicy();
    static QByteArray configuredHost();
    bool trusts(const QHostAddress &peer) const;
    QByteArray host;
    bool useRealIp = false;
    QByteArray newClient() const;
    QString clientId(const QByteArray &cookie) const;

private:
    QList<QPair<QHostAddress, int>> networks_;
    QByteArray signingKey_;
    QByteArray sign(const QByteArray &nonce) const;
};
