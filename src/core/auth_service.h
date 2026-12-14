#pragma once

#include "core/reports.h"

#include <QList>
#include <functional>

struct AppStorage;
struct Account;
class AuthTransaction;

class AuthService final
{
public:
    using Clock = std::function<qint64()>;
    explicit AuthService(AppStorage &storage, Clock clock = {});
    Q_DISABLE_COPY_MOVE(AuthService)

    [[nodiscard]] bool needsSetup() const;
    void setupAdmin(const QString &username, const QString &password);
    void registerUser(const QString &username, const QString &password);
    [[nodiscard]] bool login(const QString &username, const QString &password);
    void logout();

    UserProfile profile();
    QList<LoginAttempt> loginHistory();
    void changePassword(const QString &oldPassword, const QString &newPassword);

    QList<UserProfile> listUsers(const UserFilter &filter = {});
    void setDisabled(const QString &username, bool disabled);
    void deleteUser(const QString &username);
    QList<AuditEvent> auditLog();
    Overview overview();
    ReportPage report(const ReportQuery &filter, int page = 0);
    void exportReport(const ReportQuery &filter, ReportFormat format, const QString &path);

private:
    struct Session {
        qint64 id;
        QString stamp;
    };

    Account authorize(AuthTransaction &tx, qint64 now, bool adminOnly, const QString &operation);
    enum class Action { Disable, Enable, Delete };
    void manageUser(const QString &username, Action action);

    AppStorage &storage_;
    Clock clock_;
    std::optional<Session> session_;
};
