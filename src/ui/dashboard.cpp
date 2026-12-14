#include "ui/main_window.h"
#include "ui/widgets.h"

#include <QGridLayout>
#include <QProgressBar>
#include <QVBoxLayout>

#include <algorithm>

namespace {
QFrame *metricCard(const QString &caption, qint64 value, const QString &tone)
{
    auto *card = Ui::panel();
    auto *layout = new QVBoxLayout(card);
    layout->setContentsMargins(20, 16, 20, 16);
    layout->addWidget(Ui::label(caption, "muted", true));
    layout->addWidget(Ui::label(QString::number(value), tone));
    return card;
}

QLabel *avatar(const QString &name)
{
    auto *label = Ui::label(name.left(1).toUpper(), "avatar");
    label->setAlignment(Qt::AlignCenter);
    label->setFixedSize(42, 42);
    return label;
}
}

QWidget *MainWindow::workspace(Page page, const QString &title)
{
    const bool admin = profile_.role == Role::Admin;
    auto *screen = new QWidget;
    auto *row = new QHBoxLayout(screen);
    row->setContentsMargins(0, 0, 0, 0);
    row->setSpacing(0);
    auto *sidebar = Ui::panel("sidebar");
    sidebar->setMinimumWidth(232);
    auto *menu = new QVBoxLayout(sidebar);
    menu->setContentsMargins(14, 26, 14, 20);
    menu->setSpacing(7);
    auto *brand = Ui::brand();
    brand->setContentsMargins(8, 0, 0, 0);
    menu->addWidget(brand);
    menu->addSpacing(32);
    auto *caption = Ui::label(admin ? "УПРАВЛЕНИЕ" : "ЛИЧНЫЙ КАБИНЕТ", "section");
    menu->addWidget(caption);
    auto link = [&](Page target, const QString &text, const QString &name, const QString &icon) {
        auto *button = Ui::button(text, name, "nav", icon);
        button->setCheckable(true);
        button->setChecked(page == target || (admin && target == Page::Profile
                            && (page == Page::Password || page == Page::History)));
        menu->addWidget(button);
        connect(button, &QPushButton::clicked, this, [this, target] { openPage(target); });
    };
    if (admin) {
        link(Page::Overview, "Обзор", "navOverview", "overview");
        link(Page::Users, "Пользователи", "navUsers", "users");
        link(Page::Audit, "Журнал безопасности", "navAudit", "journal");
        menu->addSpacing(20);
        menu->addWidget(Ui::label("ЛИЧНЫЙ КАБИНЕТ", "section"));
    }
    link(Page::Profile, admin ? "Мой профиль" : "Профиль", "navProfile", "profile");
    if (!admin) {
        link(Page::History, "История входов", "navHistory", "history");
        link(Page::Password, "Изменение пароля", "navPassword", "lock");
    }
    menu->addStretch();
    auto *identity = Ui::panel("identity");
    auto *info = new QHBoxLayout(identity);
    info->setContentsMargins(6, 18, 6, 8);
    info->addWidget(avatar(profile_.username));
    auto *account = new QVBoxLayout;
    account->setSpacing(3);
    auto *name = Ui::label(profile_.username, "field", true);
    name->setMaximumWidth(160);
    QString wrapped = profile_.username;
    for (int pos = 10; pos < wrapped.size(); pos += 11) {
        wrapped.insert(pos, QChar(0x200b));
    }
    name->setText(wrapped);
    name->setToolTip(profile_.username);
    account->addWidget(name);
    account->addWidget(Ui::label(Reports::roleName(profile_.role), "hint"));
    info->addLayout(account, 1);
    menu->addWidget(identity);
    auto *exit = Ui::button("Выйти", "logout", "nav", "exit");
    connect(exit, &QPushButton::clicked, this, &MainWindow::logout);
    menu->addWidget(exit);
    row->addWidget(sidebar);

    auto *main = new QVBoxLayout;
    main->setContentsMargins(30, 29, 30, 28);
    main->setSpacing(24);
    auto *heading = new QHBoxLayout;
    auto *label = Ui::label(title, "title");
    label->setObjectName("pageTitle");
    heading->addWidget(label);
    heading->addStretch();
    if (page != Page::Password) {
        auto *refresh = Ui::button("Обновить", "refresh", "secondary", "refresh");
        connect(refresh, &QPushButton::clicked, this, [this, page] { openPage(page); });
        heading->addWidget(refresh);
    }
    main->addLayout(heading);
    auto *body = new QWidget;
    main->addWidget(body, 1);
    row->addLayout(main, 1);
    auto *badge = Ui::label("AA", "badge");
    menu->insertWidget(0, badge, 0, Qt::AlignHCenter);
    const auto buttons = sidebar->findChildren<QPushButton *>();
    for (auto *button : buttons) {
        button->setAccessibleName(button->text());
        button->setToolTip(button->text());
    }
    replaceScreen(screen);
    adapt_ = [sidebar, brand, badge, identity, buttons, main, menu](int width) {
        const bool compact = width < 1000;
        sidebar->setMinimumWidth(compact ? 76 : 232);
        menu->setContentsMargins(compact ? 10 : 14, 26, compact ? 10 : 14, 20);
        for (auto *section : sidebar->findChildren<QLabel *>()) {
            if (section->property("kind") == "section") {
                section->setVisible(!compact);
            }
        }
        identity->setVisible(!compact);
        badge->setVisible(compact);
        brand->setVisible(!compact);
        for (auto *button : buttons) {
            button->setText(compact ? QString() : button->accessibleName());
        }
        const int margin = compact ? 16 : 30;
        main->setContentsMargins(margin, 24, margin, 24);
    };
    adapt_(width());
    return body;
}

void MainWindow::showProfile(const UserProfile &profile)
{
    auto *body = workspace(Page::Profile, profile.role == Role::Admin ? "Мой профиль" : "Профиль");
    auto *layout = new QVBoxLayout(body);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(18);
    auto *card = Ui::panel();
    auto *details = new QGridLayout(card);
    details->setContentsMargins(26, 26, 26, 26);
    details->setVerticalSpacing(18);
    details->setHorizontalSpacing(20);
    details->addWidget(avatar(profile.username), 0, 0);
    details->addWidget(Ui::label(profile.username, "heroTitle"), 0, 1, 1, 2);
    details->addWidget(Ui::label("Роль", "muted"), 1, 0, 1, 2);
    details->addWidget(Ui::label(Reports::roleName(profile.role), "field"), 1, 2);
    details->addWidget(Ui::label("Дата регистрации", "muted"), 2, 0, 1, 2);
    details->addWidget(Ui::label(Reports::dateTime(profile.createdAt), "field"), 2, 2);
    details->addWidget(Ui::label("Последний успешный вход", "muted"), 3, 0, 1, 2);
    details->addWidget(Ui::label(profile.lastLoginAt ? Reports::dateTime(*profile.lastLoginAt) : "—",
                                "field"), 3, 2);
    details->setColumnStretch(1, 1);
    details->setColumnStretch(2, 2);
    layout->addWidget(card);
    auto *actions = new QHBoxLayout;
    auto *history = Ui::button("История входов", "profileHistory", "secondary", "history");
    auto *password = Ui::button("Изменить пароль", "profilePassword", "primary", "lock");
    actions->addWidget(password);
    actions->addWidget(history);
    actions->addStretch();
    layout->addLayout(actions);
    layout->addStretch();
    connect(history, &QPushButton::clicked, this, [this] { openPage(Page::History); });
    connect(password, &QPushButton::clicked, this, [this] { openPage(Page::Password); });
}

void MainWindow::showOverview(const Overview &overview, const ReportPage &events)
{
    auto *body = workspace(Page::Overview, "Обзор");
    auto *layout = new QVBoxLayout(body);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(18);
    auto *metrics = new QHBoxLayout;
    metrics->setSpacing(14);
    metrics->addWidget(metricCard("Всего пользователей", overview.users, "total"), 1);
    metrics->addWidget(metricCard("Отключено", overview.disabled, "total"), 1);
    metrics->addWidget(metricCard("Временно заблокировано", overview.locked, "accentTotal"), 1);
    layout->addLayout(metrics);
    auto *activity = Ui::panel();
    auto *counts = new QVBoxLayout(activity);
    counts->setContentsMargins(22, 18, 22, 22);
    counts->setSpacing(13);
    auto *title = new QHBoxLayout;
    title->addWidget(Ui::label("Попытки входа", "subheading"));
    title->addStretch();
    title->addWidget(Ui::label("За всё время", "hint"));
    counts->addLayout(title);
    auto *stats = new QHBoxLayout;
    stats->addWidget(Ui::label(QString("Успешные   %1").arg(overview.successes), "success"));
    stats->addStretch();
    stats->addWidget(Ui::label(QString("Неуспешные   %1").arg(overview.failures), "error"));
    counts->addLayout(stats);
    auto *bar = new QProgressBar;
    bar->setObjectName("ratio");
    bar->setTextVisible(false);
    bar->setRange(0, 1000);
    bar->setValue(qRound(1000.0 * overview.successes /
                         std::max<qint64>(1, overview.successes + overview.failures)));
    bar->setFixedHeight(9);
    counts->addWidget(bar);
    layout->addWidget(activity);
    auto *recent = Ui::panel();
    auto *grid = new QGridLayout(recent);
    grid->setContentsMargins(22, 14, 22, 22);
    grid->setVerticalSpacing(14);
    grid->setHorizontalSpacing(16);
    grid->addWidget(Ui::label("Последние события", "subheading"), 0, 0, 1, 2);
    auto *all = Ui::button("Открыть журнал", "openAudit", "link");
    connect(all, &QPushButton::clicked, this, [this] { openPage(Page::Audit); });
    grid->addWidget(all, 0, 2, Qt::AlignRight);
    for (int i = 0; i < std::min<qsizetype>(5, events.rows.size()); ++i) {
        const auto &event = events.rows[i];
        grid->addWidget(Ui::label(event[1], "field"), i + 1, 0);
        grid->addWidget(Ui::label(event[3] == "—" ? event[2] : event[3], "muted", true), i + 1, 1);
        grid->addWidget(Ui::label(event[0], "hint"), i + 1, 2, Qt::AlignRight);
    }
    grid->setColumnStretch(1, 1);
    layout->addWidget(recent);
    layout->addStretch();
}
