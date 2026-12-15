#include "server/owner.h"
#include "database/server_store.h"
#include "security/auth_policy.h"

#include <QDateTime>
#include <QScopeGuard>
#include <QTextStream>

#include <termios.h>
#include <unistd.h>

namespace {
void readSecret(const QString &prompt, QByteArray &buffer)
{
    termios original{};
    if (tcgetattr(STDIN_FILENO, &original))
        throw std::runtime_error("Для ввода пароля нужен локальный терминал.");
    auto mode = original;
    mode.c_lflag &= ~(ECHO | ECHONL | ISIG);
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &mode))
        throw std::runtime_error("Не удалось отключить отображение ввода.");
    const auto restore = qScopeGuard([&] {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &original);
        QTextStream(stderr) << "\n";
    });
    QTextStream(stderr) << prompt << Qt::flush;
    const auto count = ::read(STDIN_FILENO, buffer.data(), buffer.size());
    if (count < 1 || buffer.at(count - 1) != '\n' || buffer.contains('\x03'))
        throw std::runtime_error("Ввод прерван или слишком длинный пароль.");
    buffer.resize(count - 1);
}
}

void initializeOwner(ServerStore &store, const QString &username)
{
    if (!AuthPolicy::validUsername(username))
        throw std::runtime_error("Логин должен содержать 3–32 символа A–Z, a–z, 0–9, _ . -");
    if (store.scalar("SELECT count(*) FROM users").toInt())
        throw std::runtime_error("Владелец создаётся только при пустой базе.");
    QByteArray first(514, 0), second(514, 0);
    const auto wipe = qScopeGuard([&] {
        sodium_memzero(first.data(), first.size());
        sodium_memzero(second.data(), second.size());
    });
    readSecret("Пароль владельца: ", first);
    readSecret("Повторите пароль: ", second);
    if (first != second)
        throw std::runtime_error("Пароли не совпадают.");
    createInitialOwner(store, username, first);
}

void createInitialOwner(ServerStore &store, const QString &username, const QByteArray &password)
{
    if (!AuthPolicy::validUsername(username) || !password.isValidUtf8()
        || !AuthPolicy::validPassword(QString::fromUtf8(password)))
        throw std::runtime_error("Проверьте логин и длину пароля владельца (15–128 символов).");
    const auto hash = store.passwords.hash(password);
    const auto now = QDateTime::currentSecsSinceEpoch();
    ServerTransaction tx(store);
    if (store.run("INSERT INTO users(username,password_hash,role,created) "
                  "SELECT ?,?,'owner',? WHERE NOT EXISTS(SELECT 1 FROM users)",
                  {username, hash, now}).numRowsAffected() != 1)
        throw std::runtime_error("Хранилище уже настроено.");
    store.audit(now, "Создан владелец", {}, username);
    tx.commit();
}
