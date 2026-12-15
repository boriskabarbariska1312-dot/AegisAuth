#include "core/auth_service.h"
#include "core/app_storage.h"
#include "database/auth_transaction.h"
#include "security/auth_policy.h"

#include <QDateTime>

#include <algorithm>
#include <utility>

namespace {
void validateRegistration(const QString &username, const QString &password)
{
    if (!AuthPolicy::validUsername(username)) {
        throw AuthError("Логин должен содержать от 3 до 32 латинских букв, цифр или знаков _ . -");
    }
    if (!AuthPolicy::validPassword(password)) {
        throw AuthError("Длина пароля должна быть от 15 до 128 символов.");
    }
}

void rejectLogin(AuthTransaction &tx, const Account *account, const QString &reason, qint64 now)
{
    tx.logAttempt(account, account ? account->profile.username : QStringLiteral("[без привязки]"),
                  false, reason, now);
    tx.audit(nullptr, account, "login_failed", Reports::reasonName(reason), now);
}
}

AuthService::AuthService(AppStorage &storage, Clock clock)
    : storage_(storage), clock_(clock ? std::move(clock) : Clock(QDateTime::currentSecsSinceEpoch))
{
}

bool AuthService::needsSetup() const
{
    return !storage_.database.hasUsers();
}

void AuthService::setupAdmin(const QString &username, const QString &password)
{
    validateRegistration(username, password);
    AuthTransaction tx(storage_.database);
    if (!needsSetup()) {
        throw AuthError("Первоначальная настройка уже выполнена.");
    }
    const auto now = clock_();
    const auto account = tx.insertFirstAdmin(username, AuthPolicy::hashPassword(storage_.passwords, password), now);
    tx.audit(nullptr, &account, "admin_created", "Создан первый администратор", now);
    tx.commit();
}

void AuthService::registerUser(const QString &username, const QString &password)
{
    validateRegistration(username, password);
    AuthTransaction tx(storage_.database);
    if (needsSetup()) {
        throw AuthError("Сначала создайте администратора.");
    }
    const auto now = clock_();
    const auto account = tx.insertUser(username, AuthPolicy::hashPassword(storage_.passwords, password), now);
    tx.audit(nullptr, &account, "user_registered", "Зарегистрирован пользователь", now);
    tx.commit();
}

bool AuthService::login(const QString &username, const QString &password)
{
    logout();
    AuthTransaction tx(storage_.database);
    const auto now = clock_();
    tx.clearExpiredLocks(now);
    if (tx.rateLimited(now)) {
        tx.recordRateLimit(now);
        tx.commit();
        return false;
    }

    const auto account = AuthPolicy::validUsername(username) ? tx.find(username) : std::nullopt;
    const Account *user = account ? &*account : nullptr;
    const bool eligible = user && !user->profile.disabled && !user->profile.lockedUntil;
    const bool verified = AuthPolicy::checkPassword(storage_.passwords, password,
                                                     eligible ? user->hash : QString());
    if (eligible && verified) {
        tx.recordSuccess(user->id, now);
        tx.logAttempt(user, user->profile.username, true, "success", now);
        tx.audit(user, user, "login_success", "Успешный вход", now);
        tx.commit();
        session_ = Session{user->id, user->stamp};
        return true;
    }

    QString reason = "unknown";
    if (eligible) {
        reason = "wrong_password";
        const int failures = std::min(user->failures, AuthPolicy::failureLimit - 1) + 1;
        std::optional<qint64> until;
        if (failures >= AuthPolicy::failureLimit) {
            until = now + AuthPolicy::lockSeconds;
            tx.audit(nullptr, user, "temporary_lock", "Вход заблокирован на 60 секунд", now);
        }
        tx.recordFailure(user->id, failures, until);
    } else if (user) {
        reason = user->profile.disabled ? "disabled" : "locked";
    }
    rejectLogin(tx, user, reason, now);
    tx.commit();
    return false;
}

void AuthService::logout()
{
    session_.reset();
}

Account AuthService::authorize(AuthTransaction &tx, qint64 now, bool adminOnly,
                               const QString &operation)
{
    tx.clearExpiredLocks(now);
    const auto actor = session_ ? tx.find(session_->id) : std::nullopt;
    if (!actor || actor->profile.disabled || actor->stamp != session_->stamp) {
        logout();
        tx.audit(nullptr, nullptr, "access_denied", operation, now);
        tx.commit();
        throw SessionExpired("Сессия завершена. Войдите снова.");
    }
    if (adminOnly && actor->profile.role != Role::Admin) {
        tx.audit(&*actor, nullptr, "access_denied", operation, now);
        tx.commit();
        throw AuthError("Недостаточно полномочий.");
    }
    return *actor;
}

UserProfile AuthService::profile()
{
    AuthTransaction tx(storage_.database);
    const auto actor = authorize(tx, clock_(), false, "Просмотр профиля");
    tx.commit();
    return actor.profile;
}

QList<LoginAttempt> AuthService::loginHistory()
{
    AuthTransaction tx(storage_.database);
    const auto actor = authorize(tx, clock_(), false, "Просмотр истории входов");
    auto result = tx.history(actor.id);
    tx.commit();
    return result;
}

void AuthService::changePassword(const QString &oldPassword, const QString &newPassword)
{
    AuthTransaction tx(storage_.database);
    const auto now = clock_();
    const auto actor = authorize(tx, now, false, "Изменение пароля");
    if (!AuthPolicy::validPassword(newPassword)) {
        throw AuthError("Длина пароля должна быть от 15 до 128 символов.");
    }
    if (!AuthPolicy::checkPassword(storage_.passwords, oldPassword, actor.hash)) {
        tx.audit(&actor, &actor, "access_denied", "Неверный текущий пароль", now);
        tx.commit();
        throw AuthError("Неверный текущий пароль.");
    }
    const auto updated = tx.updatePassword(actor.id, AuthPolicy::hashPassword(storage_.passwords, newPassword));
    tx.audit(&actor, &actor, "password_changed", "Пароль изменён", now);
    tx.commit();
    session_ = Session{updated.id, updated.stamp};
}

QList<UserProfile> AuthService::listUsers(const UserFilter &filter)
{
    AuthTransaction tx(storage_.database);
    authorize(tx, clock_(), true, "Просмотр пользователей");
    auto result = tx.users(filter);
    tx.commit();
    return result;
}

void AuthService::setDisabled(const QString &username, bool disabled)
{
    manageUser(username, disabled ? Action::Disable : Action::Enable);
}

void AuthService::deleteUser(const QString &username)
{
    manageUser(username, Action::Delete);
}

void AuthService::manageUser(const QString &username, Action action)
{
    AuthTransaction tx(storage_.database);
    const auto now = clock_();
    const auto actor = authorize(tx, now, true, "Управление учётными записями");
    if (!AuthPolicy::validUsername(username)) {
        throw AuthError("Некорректный логин.");
    }
    const auto target = tx.find(username);
    if (!target) {
        throw AuthError("Пользователь не найден.");
    }
    if (action != Action::Enable && target->profile.role == Role::Admin
        && !target->profile.disabled && tx.lastAdmin(target->id)) {
        tx.audit(&actor, &*target, "access_denied", "Защита последнего администратора", now);
        tx.commit();
        throw AuthError("Нельзя отключить или удалить последнего действующего администратора.");
    }

    if (action == Action::Delete) {
        tx.audit(&actor, &*target, "user_deleted", "Учётная запись удалена", now);
        tx.remove(target->id);
    } else {
        const bool disable = action == Action::Disable;
        tx.setDisabled(target->id, disable);
        tx.audit(&actor, &*target, disable ? "user_disabled" : "user_enabled",
                 disable ? "Учётная запись отключена" : "Учётная запись включена", now);
    }
    tx.commit();
    if (actor.id == target->id && action != Action::Enable) {
        logout();
    }
}

QList<AuditEvent> AuthService::auditLog()
{
    AuthTransaction tx(storage_.database);
    authorize(tx, clock_(), true, "Просмотр журнала безопасности");
    auto result = tx.events();
    tx.commit();
    return result;
}
