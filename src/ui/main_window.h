#pragma once

#include "ui/service_runner.h"
#include "ui/credentials_form.h"

#include <QPointer>

class QProgressBar;
class QScrollArea;
class QLabel;
class ReportView;

class MainWindow final : public QWidget
{
public:
    explicit MainWindow(QWidget *parent = nullptr);
    bool busy() const { return busy_; }

private:
    enum class Page { Overview, Users, Audit, Profile, History, Password };

    template<class Work, class Done>
    void run(const QString &message, Work work, Done done)
    {
        if (busy_) {
            return;
        }
        setBusy(true);
        notice(message);
        runner_.submit(work, [this, done](const auto &result) {
            setBusy(false);
            notice({});
            done(result);
        }, [this](const QString &error, bool expired) {
            setBusy(false);
            if (expired) {
                showForm(FormMode::Login);
            }
            notice(error, "error");
        });
    }

    void resizeEvent(QResizeEvent *event) override;
    void start();
    void setBusy(bool busy);
    void notice(const QString &message, const QString &kind = "muted");
    void replaceScreen(QWidget *screen);
    void showForm(FormMode mode);
    void bindForm(CredentialsForm *form);
    void submit(CredentialsForm *form);
    void openPage(Page page);
    QWidget *workspace(Page page, const QString &title);
    void showProfile(const UserProfile &profile);
    void showOverview(const Overview &overview, const ReportPage &events);
    void showReport(Page page, ReportKind kind);
    void logout();

    std::function<void(int)> adapt_;
    QScrollArea *scroll_;
    QLabel *message_;
    QProgressBar *progress_;
    QPointer<QWidget> focus_;
    bool busy_ = false;
    UserProfile profile_{};
    ServiceRunner runner_;
};
