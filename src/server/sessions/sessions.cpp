#include "server/sessions/sessions.h"
#include "database/server_store.h"

#include <QScopeGuard>

namespace Web {
constexpr int idle = 15 * 60;
constexpr int lifetime = 8 * 3600;

QByteArray secret()
{
    QByteArray bytes(32, 0);
    const auto wipe = qScopeGuard([&] { sodium_memzero(bytes.data(), bytes.size()); });
    randombytes_buf(bytes.data(), bytes.size());
    return bytes.toHex();
}

QByteArray digest(const QByteArray &value)
{
    QByteArray hash(crypto_generichash_BYTES, 0);
    if (crypto_generichash(reinterpret_cast<unsigned char *>(hash.data()), hash.size(),
                           reinterpret_cast<const unsigned char *>(value.constData()),
                           value.size(), nullptr, 0))
        throw std::runtime_error("Ошибка хеширования.");
    return hash;
}

void rotateLogs(ServerStore &store, qint64 now)
{
    // Плановая очистка, вне пути обработки каждого HTTP-запроса.
    for (const QString &table : {QStringLiteral("audit_log"), QStringLiteral("login_attempts")}) {
        store.run("DELETE FROM " + table + " WHERE at<? OR id<=(SELECT id FROM " + table
                  + " ORDER BY id DESC LIMIT 1 OFFSET ?)", {now - 30 * 86400, 50000});
    }
}

void purge(ServerStore &store, qint64 now)
{
    store.run("DELETE FROM sessions WHERE seen<=? OR created<=? OR seen>?",
              {now - idle, now - lifetime, now});
    store.run("DELETE FROM rate_limits WHERE at<=? OR at>?", {now - 60, now});
    store.run("INSERT INTO audit_log(at,event,target) SELECT ?,?,username FROM users u "
              "JOIN admin_invitations i ON u.id=i.user_id WHERE i.state='pending' AND i.expires<=?",
              {now, "Истёк срок приглашения", now});
    store.run("UPDATE admin_invitations SET state='expired' WHERE state='pending' AND expires<=?", {now});
}

QByteArray issue(ServerStore &store, qint64 id, qint64 now)
{
    const auto token = secret();
    if (store.run("INSERT INTO sessions(digest,user_id,session_stamp,role,created,seen) "
                  "SELECT ?,id,session_stamp,role,?,? FROM users WHERE id=? AND disabled=0",
                  {digest(token), now, now, id}).numRowsAffected() != 1)
        throw std::runtime_error("Ошибка создания сессии.");
    return token;
}

std::optional<Actor> authenticate(ServerStore &store, const QByteArray &cookie, qint64 now, bool touch)
{
    if (cookie.size() != 64)
        return {};
    const auto hash = digest(cookie);
    auto q = store.run("SELECT u.id,u.username,u.role,u.created FROM users u "
                       "JOIN sessions s ON s.user_id=u.id WHERE s.digest=? AND u.disabled=0 "
                       "AND u.session_stamp=s.session_stamp AND u.role=s.role "
                       "AND s.created>? AND s.seen>? AND s.seen<=?",
                       {hash, now - lifetime, now - idle, now});
    if (!store.next(q))
        return {};
    Actor actor{q.value(0).toLongLong(), q.value(1).toString(), q.value(2).toString(),
                q.value(3).toLongLong()};
    q.finish();
    if (touch)
        store.run("UPDATE sessions SET seen=? WHERE digest=?", {now, hash});
    return actor;
}
}
