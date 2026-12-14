#include "core/reports.h"

#include <QDateTime>

QStringList Reports::columns(ReportKind kind)
{
    switch (kind) {
    case ReportKind::History:
        return {"Дата и время", "Результат", "Описание"};
    case ReportKind::Users:
        return {"Логин", "Роль", "Состояние", "Регистрация", "Последний вход"};
    case ReportKind::Audit:
        return {"Дата и время", "Событие", "Инициатор", "Учётная запись", "Описание"};
    }
    throw AuthError("Неизвестный вид отчёта.");
}

const QMap<QString, QString> &Reports::eventNames()
{
    static const QMap<QString, QString> names{
        {"admin_created", "Создание администратора"}, {"user_registered", "Регистрация"},
        {"login_success", "Успешный вход"}, {"login_failed", "Отказ во входе"},
        {"temporary_lock", "Временная блокировка"}, {"password_changed", "Смена пароля"},
        {"user_disabled", "Отключение"}, {"user_enabled", "Включение"},
        {"user_deleted", "Удаление"}, {"access_denied", "Отказ в доступе"},
        {"rate_limited", "Лимит попыток"}, {"report_export", "Экспорт отчёта"}
    };
    return names;
}

QString Reports::dateTime(qint64 seconds)
{
    return QDateTime::fromSecsSinceEpoch(seconds).toString("dd.MM.yyyy  HH:mm:ss");
}

QString Reports::roleName(Role role)
{
    return role == Role::Admin ? "Администратор" : "Пользователь";
}

QString Reports::reasonName(const QString &reason)
{
    static const QMap<QString, QString> names{
        {"success", "Успешный вход"}, {"unknown", "Неизвестный логин"},
        {"wrong_password", "Неверный пароль"}, {"disabled", "Учётная запись отключена"},
        {"locked", "Вход временно заблокирован"}, {"rate_limited", "Превышен лимит попыток"}
    };
    return names.value(reason, "Вход отклонён");
}
