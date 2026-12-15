#include "server/cloud/proxy.h"
#include "server/sessions/sessions.h"

#include <QRegularExpression>
#include <sodium.h>

QByteArray ProxyPolicy::configuredHost()
{
    const auto host = qgetenv("AEGIS_HOST");
    static const QRegularExpression domain(
        R"(\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\z)");
    if (host.size() > 253 || !domain.match(QString::fromLatin1(host)).hasMatch())
        throw std::runtime_error("Задайте AEGIS_HOST без схемы, пути и порта.");
    return host;
}

ProxyPolicy::ProxyPolicy() : host(configuredHost()), signingKey_(Web::secret())
{
    for (const auto &cidr : qEnvironmentVariable("AEGIS_PROXY_CIDRS").split(',')) {
        const auto network = QHostAddress::parseSubnet(cidr.trimmed());
        if (network.first.isNull() || network.second <= 0 || !cidr.contains('/'))
            throw std::runtime_error("Требуются явные CIDR доверенных прокси в AEGIS_PROXY_CIDRS.");
        networks_.append(network);
    }
    const auto mode = qgetenv("AEGIS_REAL_IP");
    if (!mode.isEmpty() && mode != "0" && mode != "1")
        throw std::runtime_error("AEGIS_REAL_IP принимает 0 или 1.");
    useRealIp = mode == "1";
}

bool ProxyPolicy::trusts(const QHostAddress &peer) const
{
    for (const auto &network : networks_) {
        if (peer.isInSubnet(network))
            return true;
    }
    return false;
}

QByteArray ProxyPolicy::sign(const QByteArray &nonce) const
{
    QByteArray mac(crypto_generichash_BYTES, 0);
    if (crypto_generichash(reinterpret_cast<unsigned char *>(mac.data()), mac.size(),
                           reinterpret_cast<const unsigned char *>(nonce.constData()), nonce.size(),
                           reinterpret_cast<const unsigned char *>(signingKey_.constData()), signingKey_.size()))
        throw std::runtime_error("Ошибка подписи идентификатора.");
    return mac.toHex();
}

QByteArray ProxyPolicy::newClient() const
{
    const auto nonce = Web::secret();
    return nonce + sign(nonce);
}

QString ProxyPolicy::clientId(const QByteArray &cookie) const
{
    if (cookie.size() != 128)
        return {};
    const auto nonce = cookie.first(64);
    const auto mac = sign(nonce);
    if (sodium_memcmp(mac.constData(), cookie.constData() + 64, mac.size()) != 0)
        return {};
    return "browser:" + QString::fromLatin1(Web::digest(nonce).toHex());
}
