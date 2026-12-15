#include "server/api/service.h"
#include "server/sessions/sessions.h"
#include "database/server_store.h"
#include "security/auth_policy.h"

namespace Web {
namespace {
Response invalid()
{
    return error(400, "Проверьте поля запроса.");
}

Response denied(ServerStore &db, qint64 now, const Actor &actor)
{
    db.audit(now, "Отказ в доступе", actor.username);
    return error(403, "Недостаточно полномочий.", "permission");
}

Response wrongConfirmation(ServerStore &db, qint64 now, const Actor &actor)
{
    db.audit(now, "Отказ в доступе", actor.username);
    return error(403, "Проверьте текущий пароль.", "confirmation");
}

bool allowed(ServerStore &db, const Request &r, qint64 now, const QString &account,
             int perIp, int perAccount, bool *reserved = nullptr)
{
    // Общий бюджет расходуют только принятые операции. Идентификатор клиента задаёт транспорт.
    const int used = db.scalar("SELECT count(*) FROM rate_limits").toInt();
    // Последние 10 операций оставляем входу владельца, сохраняя блокировку и квоты.
    if (used >= 120 || (used >= 110 && (r.action != "login"
        || !db.scalar("SELECT EXISTS(SELECT 1 FROM users WHERE role='owner' AND username=?)",
                      {account}).toBool()))
        || db.scalar("SELECT count(*) FROM rate_limits WHERE operation=? AND ip=?",
                     {r.action, r.ip}).toInt() >= perIp
        || db.scalar("SELECT count(*) FROM rate_limits WHERE operation=? AND account=?",
                     {r.action, account}).toInt() >= perAccount)
        return false;
    if (reserved)
        *reserved = used >= 110;
    db.run("INSERT INTO rate_limits(at,operation,ip,account) VALUES(?,?,?,?)",
           {now, r.action, r.ip, account});
    return true;
}

Response limited()
{
    return error(429, "Слишком много запросов. Подождите минуту и повторите попытку.", "rate_limit");
}

Response credentials(ServerStore &db, const Request &r, qint64 now)
{
    const auto name = r.fields["username"].toString();
    const auto password = r.fields["password"].toString();
    if (r.fields.size() != 2 || !r.fields["username"].isString() || !r.fields["password"].isString())
        return invalid();
    if (!AuthPolicy::validUsername(name))
        return error(400, "Логин должен содержать от 3 до 32 латинских букв, цифр, точек, дефисов или подчёркиваний.", "username");
    if (!AuthPolicy::validPassword(password))
        return error(400, "Пароль должен содержать от 15 до 128 символов.", "password");
    if (r.action == "register") {
        if (!allowed(db, r, now, name, 12, 4))
            return limited();
        const auto hash = AuthPolicy::hashPassword(db.passwords, password);
        if (db.run("INSERT INTO users(username,password_hash,created) VALUES(?,?,?) "
                   "ON CONFLICT(username) DO NOTHING", {name, hash, now}).numRowsAffected())
            db.audit(now, "Регистрация", {}, name);
        return Response({{"ok", true}}, 202);
    }

    bool reserved = false;
    if (!allowed(db, r, now, name, 30, 15, &reserved))
        return limited();
    auto q = db.run("SELECT id,username,password_hash,disabled,locked_until,failures "
                    "FROM users WHERE username=?", {name});
    const bool found = db.next(q);
    const QVariant id = found ? q.value(0) : QVariant();
    const QString target = found ? q.value(1).toString() : QString();
    const qint64 until = found ? q.value(4).toLongLong() : 0;
    const bool eligible = found && !q.value(3).toBool() && until <= now;
    const int failures = found && !until ? q.value(5).toInt() : 0;
    const QString hash = eligible ? q.value(2).toString() : QString();
    q.finish();
    const bool success = AuthPolicy::checkPassword(db.passwords, password, hash);
    db.run("INSERT INTO login_attempts(user_id,at,success) VALUES(?,?,?)", {id, now, int(success)});
    if (!success) {
        if (eligible) {
            const bool lock = failures + 1 >= AuthPolicy::failureLimit;
            db.run("UPDATE users SET failures=?,locked_until=? WHERE id=?",
                   {failures + 1, lock ? now + AuthPolicy::lockSeconds : 0, id});
            if (lock)
                db.audit(now, "Временная блокировка", {}, target);
        }
        db.audit(now, "Отказ во входе", {}, target);
        // В резерве отказ не должен выдавать логин владельца по отличию 401 от 429.
        if (reserved)
            return limited();
        return error(401, "Проверьте логин и пароль. После пяти ошибок вход временно ограничен. "
                          "Повторите попытку через минуту.", "credentials");
    }
    db.run("UPDATE users SET failures=0,locked_until=0 WHERE id=?", {id});
    db.run("DELETE FROM sessions WHERE digest=?", {digest(r.cookie)});
    db.audit(now, "Вход", target);
    Response response;
    response.token = issue(db, id.toLongLong(), now);
    return response;
}

Response activate(ServerStore &db, const Actor &actor, const Request &r, qint64 now)
{
    if (actor.role != "user")
        return denied(db, now, actor);
    if (!allowed(db, r, now, actor.username, 12, 5))
        return limited();
    const auto key = r.fields["key"].toString().toLatin1();
    if (r.fields.size() != 1 || key.size() != 64
        || db.run("UPDATE admin_invitations SET state='used' WHERE digest=? AND user_id=? "
                  "AND state='pending' AND created<=? AND expires>?",
                  {digest(key), actor.id, now, now}).numRowsAffected() != 1) {
        db.audit(now, "Отказ в активации", actor.username);
        return error(400, "Приглашение недействительно.");
    }
    if (db.run("UPDATE users SET role='admin' WHERE id=? AND role='user' AND disabled=0",
               {actor.id}).numRowsAffected() != 1)
        throw std::runtime_error("Ошибка активации.");
    db.audit(now, "Приглашение активировано", actor.username);
    return Response();
}

Response manage(ServerStore &db, const Actor &actor, const Request &r, qint64 now)
{
    const auto action = r.action;
    const bool invite = action == "invitations/create";
    const bool owner = actor.role == "owner";
    if (actor.role == "user" || (!owner && (invite || action == "invitations/revoke" || action == "users/demote")))
        return denied(db, now, actor);
    const auto name = r.fields["username"].toString();
    if (!AuthPolicy::validUsername(name) || r.fields.size() != (invite ? 2 : 1))
        return invalid();
    auto q = db.run("SELECT id,username,role,disabled FROM users WHERE username=?", {name});
    if (!db.next(q))
        return error(404, "Запись не найдена.");
    const auto id = q.value(0);
    const auto target = q.value(1).toString();
    const auto role = q.value(2).toString();
    const auto disabled = q.value(3).toBool();
    q.finish();
    if (role == "owner" || (role == "admin" && !owner))
        return denied(db, now, actor);
    if (invite) {
        if (role != "user" || disabled || !r.fields["password"].isString())
            return invalid();
        if (!allowed(db, r, now, actor.username, 10, 5))
            return limited();
        const auto hash = db.scalar("SELECT password_hash FROM users WHERE id=?", {actor.id});
        if (!AuthPolicy::checkPassword(db.passwords, r.fields["password"].toString(), hash.toString()))
            return wrongConfirmation(db, now, actor);
        const auto key = secret();
        if (!db.run("INSERT INTO admin_invitations(digest,user_id,created,expires,state) "
                    "VALUES(?,?,?,?,'pending') ON CONFLICT DO NOTHING",
                    {digest(key), id, now, now + 900}).numRowsAffected())
            return error(409, "Уже есть активное приглашение.");
        db.audit(now, "Создано приглашение", actor.username, target);
        return Response({{"key", QString::fromLatin1(key)}, {"expires", now + 900}}, 201);
    }
    QString event;
    if (action == "invitations/revoke") {
        if (!db.run("UPDATE admin_invitations SET state='revoked' WHERE user_id=? AND state='pending'",
                    {id}).numRowsAffected())
            return error(409, "Нет активного приглашения.");
        event = "Приглашение отозвано";
    } else if (action == "users/demote" && role == "admin") {
        db.run("UPDATE users SET role='user' WHERE id=?", {id});
        event = "Сняты полномочия";
    } else if (action == "users/delete") {
        db.run("DELETE FROM users WHERE id=?", {id});
        event = "Удаление";
    } else if (action == "users/disable" || action == "users/enable") {
        const bool disable = action == "users/disable";
        if (disabled == disable)
            return error(409, "Состояние уже изменилось.");
        db.run("UPDATE users SET disabled=? WHERE id=?", {int(disable), id});
        event = disable ? "Отключение" : "Включение";
    } else {
        return invalid();
    }
    db.audit(now, event, actor.username, target);
    return Response();
}

Response dispatch(ServerStore &db, const Request &r, qint64 now)
{
    if (r.action == "register" || r.action == "login")
        return credentials(db, r, now);
    // Фоновое обновление статистики не продлевает время жизни сессии.
    const auto actor = authenticate(db, r.cookie, now, r.action != "overview");
    if (!actor)
        return error(401, "Сессия завершена. Войдите снова.", "session");
    if (r.action == "me")
        return Response({{"username", actor->username}, {"role", actor->role}, {"created", actor->created}});
    if (r.action == "logout") {
        db.run("DELETE FROM sessions WHERE digest=?", {digest(r.cookie)});
        db.audit(now, "Выход", actor->username);
        return Response();
    }
    if (r.action == "password") {
        const auto password = r.fields["newPassword"].toString();
        if (r.fields.size() != 2 || !r.fields["password"].isString() || !AuthPolicy::validPassword(password))
            return error(400, "Проверьте пароль. Требуется 15–128 символов.");
        if (!allowed(db, r, now, actor->username, 10, 5))
            return limited();
        const auto hash = db.scalar("SELECT password_hash FROM users WHERE id=?", {actor->id});
        if (!AuthPolicy::checkPassword(db.passwords, r.fields["password"].toString(), hash.toString()))
            return wrongConfirmation(db, now, *actor);
        db.run("UPDATE users SET password_hash=? WHERE id=?", {AuthPolicy::hashPassword(db.passwords, password), actor->id});
        db.audit(now, "Смена пароля", actor->username);
        return Response();
    }
    if (r.action == "invitations/activate")
        return activate(db, *actor, r, now);
    if (r.action.startsWith("users/") || r.action.startsWith("invitations/"))
        return manage(db, *actor, r, now);
    if ((actor->role == "user" && r.action != "history")
        || (r.action == "invitations" && actor->role != "owner"))
        return denied(db, now, *actor);
    if (r.action == "overview") {
        return Response({{"users", db.scalar("SELECT count(*) FROM users").toLongLong()},
                         {"disabled", db.scalar("SELECT count(*) FROM users WHERE disabled=1").toLongLong()},
                         {"locked", db.scalar("SELECT count(*) FROM users WHERE locked_until>?", {now}).toLongLong()},
                         {"successes", db.scalar("SELECT count(*) FROM login_attempts WHERE success=1").toLongLong()},
                         {"failures", db.scalar("SELECT count(*) FROM login_attempts WHERE success=0").toLongLong()}});
    }
    return report(db, *actor, r, now);
}
}

Response execute(ServerStore &db, const Request &request, qint64 now)
{
    ServerTransaction tx(db);
    purge(db, now);
    auto result = dispatch(db, request, now);
    tx.commit();
    return result;
}
}
