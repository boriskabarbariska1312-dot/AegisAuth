#include "ui/main_window.h"
#include "ui/report_view.h"
#include "ui/widgets.h"

#include <QApplication>
#include <QFile>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QLineEdit>
#include <QProgressBar>
#include <QScrollArea>
#include <QVBoxLayout>

MainWindow::MainWindow(QWidget *parent)
    : QWidget(parent)
{
    setWindowTitle("AegisAuth");
    setObjectName("mainWindow");
    setWindowIcon(QIcon(":/icons/app.svg"));
    setMinimumSize(680, 480);
    resize(1100, 760);
    QFile style(":/styles/main.qss");
    if (!style.open(QIODevice::ReadOnly)) {
        throw std::runtime_error("Не удалось загрузить оформление приложения.");
    }
    setStyleSheet(QString::fromUtf8(style.readAll()));
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);
    progress_ = new QProgressBar;
    progress_->setObjectName("progress");
    progress_->setRange(0, 0);
    progress_->setTextVisible(false);
    progress_->setFixedHeight(4);
    layout->addWidget(progress_);
    message_ = Ui::label("", "muted", true);
    message_->setObjectName("message");
    message_->setAlignment(Qt::AlignCenter);
    layout->addWidget(message_);
    scroll_ = new QScrollArea;
    scroll_->setWidgetResizable(true);
    scroll_->setFrameStyle(QFrame::NoFrame);
    layout->addWidget(scroll_, 1);
    start();
}

void MainWindow::start()
{
    auto *retry = Ui::button("Повторить запуск", "retry", "primary");
    auto *screen = new QWidget;
    auto *layout = new QVBoxLayout(screen);
    layout->addWidget(retry, 0, Qt::AlignCenter);
    connect(retry, &QPushButton::clicked, this, &MainWindow::start);
    replaceScreen(screen);
    run("Открываем хранилище…", [](AuthService &auth) { return auth.needsSetup(); },
        [this](bool setup) { showForm(setup ? FormMode::Setup : FormMode::Login); });
}

void MainWindow::setBusy(bool busy)
{
    busy_ = busy;
    progress_->setVisible(busy);
    if (busy) {
        focus_ = QApplication::focusWidget();
    }
    scroll_->widget()->setEnabled(!busy);
    if (!busy && focus_) {
        focus_->setFocus();
    }
}

void MainWindow::notice(const QString &message, const QString &kind)
{
    Ui::style(message_, kind);
    message_->setText(message);
    message_->setVisible(!message.isEmpty());
}

void MainWindow::resizeEvent(QResizeEvent *event)
{
    QWidget::resizeEvent(event);
    if (adapt_) {
        adapt_(width());
    }
}

void MainWindow::replaceScreen(QWidget *screen)
{
    adapt_ = {};
    if (auto *old = scroll_->takeWidget()) {
        old->hide();
        old->deleteLater();
    }
    screen->layout()->setSizeConstraint(QLayout::SetMinimumSize);
    scroll_->setWidget(screen);
    screen->show();
    notice({});
}

void MainWindow::showForm(FormMode mode)
{
    profile_ = {};
    auto *screen = new QWidget;
    auto *outer = new QGridLayout(screen);
    outer->setContentsMargins(26, 24, 26, 24);
    auto *card = Ui::panel("welcome");
    card->setMaximumSize(1000, 780);
    card->setMinimumHeight(560);
    auto *row = new QHBoxLayout(card);
    row->setContentsMargins(0, 0, 0, 0);
    row->setSpacing(0);
    auto *hero = Ui::panel("hero");
    auto *left = new QVBoxLayout(hero);
    left->setContentsMargins(30, 30, 30, 32);
    left->addWidget(Ui::brand());
    left->addStretch();
    auto *illustration = new QLabel;
    illustration->setPixmap(QIcon(":/icons/shield.svg").pixmap(300, 280));
    illustration->setAlignment(Qt::AlignCenter);
    left->addWidget(illustration);
    left->addStretch();
    left->addWidget(Ui::label("Управление доступом", "heroTitle", true));
    left->addWidget(Ui::label("Учётные записи и история входов на этом устройстве.", "heroText", true));
    row->addWidget(hero, 9);
    auto *form = new CredentialsForm(mode);
    form->setMinimumWidth(395);
    row->addWidget(form, 11);
    outer->addWidget(card, 0, 0);
    auto *smallBrand = Ui::brand();
    static_cast<QVBoxLayout *>(form->layout())->insertWidget(0, smallBrand);
    bindForm(form);
    replaceScreen(screen);
    adapt_ = [row, hero, outer, smallBrand](int width) {
        const bool compact = width < 865;
        hero->setVisible(!compact);
        smallBrand->setVisible(compact);
        row->setStretch(0, compact ? 0 : 9);
        outer->setContentsMargins(compact ? 40 : 26, 24, compact ? 40 : 26, 24);
    };
    adapt_(width());
    form->focusFirst();
}

void MainWindow::bindForm(CredentialsForm *form)
{
    connect(form->submit, &QPushButton::clicked, this, [this, form] { submit(form); });
    if (form->alternate) {
        connect(form->alternate, &QPushButton::clicked, this, [this, form] {
            form->clearSecrets();
            showForm(form->mode == FormMode::Login ? FormMode::Register : FormMode::Login);
        });
    }
}

void MainWindow::submit(CredentialsForm *form)
{
    if (busy_) {
        return;
    }
    if (form->confirmation && form->password->text() != form->confirmation->text()) {
        notice("Пароли не совпадают. Повторите ввод.", "error");
        form->confirmation->setText({});
        form->confirmation->setFocus();
        return;
    }
    const auto mode = form->mode;
    const auto name = form->username ? form->username->text() : QString();
    const auto previous = form->previous ? form->previous->text() : QString();
    const auto password = form->password->text();
    form->clearSecrets();
    run(mode == FormMode::Login ? "Проверяем данные…" : "Сохраняем данные…",
        [mode, name, previous, password](AuthService &auth) -> std::optional<UserProfile> {
            switch (mode) {
            case FormMode::Login:
                if (!auth.login(name, password)) {
                    throw AuthError("Войти не удалось. Проверьте данные или повторите попытку позже.");
                }
                return auth.profile();
            case FormMode::Register: auth.registerUser(name, password); break;
            case FormMode::Setup: auth.setupAdmin(name, password); break;
            case FormMode::Password: auth.changePassword(previous, password); break;
            }
            return std::nullopt;
        }, [this, mode](const std::optional<UserProfile> &user) {
            if (user) {
                profile_ = *user;
                openPage(user->role == Role::Admin ? Page::Overview : Page::Profile);
            } else if (mode == FormMode::Password) {
                notice("Пароль изменён.", "success");
            } else {
                showForm(FormMode::Login);
                notice(mode == FormMode::Setup ? "Администратор создан. Войдите в систему."
                                              : "Регистрация завершена. Войдите в систему.", "success");
            }
        });
}

void MainWindow::logout()
{
    run("Завершаем сеанс…", [](AuthService &auth) {
        auth.logout();
        return true;
    }, [this](bool) { showForm(FormMode::Login); });
}

void MainWindow::openPage(Page page)
{
    if (busy_) {
        return;
    }
    switch (page) {
    case Page::Overview:
        run("Обновляем обзор…", [](AuthService &auth) {
            ReportQuery request;
            request.kind = ReportKind::Audit;
            return std::make_pair(auth.overview(), auth.report(request));
        }, [this](const auto &data) { showOverview(data.first, data.second); });
        break;
    case Page::Profile:
    case Page::Password:
        run("Загружаем профиль…", [](AuthService &auth) { return auth.profile(); },
            [this, page](const UserProfile &user) {
                profile_ = user;
                if (page == Page::Profile) {
                    showProfile(user);
                } else {
                    auto *body = workspace(page, "Изменение пароля");
                    auto *form = new CredentialsForm(FormMode::Password);
                    form->setMaximumWidth(610);
                    bindForm(form);
                    auto *layout = new QVBoxLayout(body);
                    layout->setContentsMargins(0, 0, 0, 0);
                    layout->addWidget(form);
                    layout->addStretch();
                    form->focusFirst();
                }
            });
        break;
    case Page::History: showReport(page, ReportKind::History); break;
    case Page::Users: showReport(page, ReportKind::Users); break;
    case Page::Audit: showReport(page, ReportKind::Audit); break;
    }
}

void MainWindow::showReport(Page page, ReportKind kind)
{
    const QString title = kind == ReportKind::History ? "История входов" :
                          kind == ReportKind::Users ? "Пользователи" : "Журнал безопасности";
    auto *body = workspace(page, title);
    auto *layout = new QVBoxLayout(body);
    layout->setContentsMargins(0, 0, 0, 0);
    auto *view = new ReportView(kind);
    layout->addWidget(view);
    adapt_ = [sidebar = adapt_, view](int width) {
        sidebar(width);
        view->compact(width < 1100);
    };
    adapt_(width());
    view->request = [this, view](ReportQuery filter, int number) {
        run("Загружаем данные…", [filter, number](AuthService &auth) {
            return auth.report(filter, number);
        }, [view, number, filter](const ReportPage &result) { view->display(result, number, filter); });
    };
    view->save = [this](ReportQuery filter, ReportFormat format, QString path) {
        run("Сохраняем отчёт…", [filter, format, path](AuthService &auth) {
            auth.exportReport(filter, format, path);
            return true;
        }, [this](bool) { notice("Отчёт сохранён.", "success"); });
    };
    view->manage = [this, view](QString name, bool remove, bool disable) {
        run("Обновляем учётную запись…", [name, remove, disable](AuthService &auth) {
            if (remove) {
                auth.deleteUser(name);
            } else {
                auth.setDisabled(name, disable);
            }
            return true;
        }, [view](bool) { view->reload(); });
    };
    view->load();
}
