#include "ui/main_window.h"

#include <QDebug>
#include <QFile>
#include <QHBoxLayout>
#include <QLabel>
#include <QVBoxLayout>

MainWindow::MainWindow(QWidget *parent)
    : QWidget(parent)
{
    setWindowTitle(QStringLiteral("AegisAuth"));
    setObjectName(QStringLiteral("mainWindow"));
    resize(520, 240);

    auto *badge = new QLabel(QStringLiteral("AA"), this);
    badge->setObjectName(QStringLiteral("badge"));
    badge->setAlignment(Qt::AlignCenter);

    auto *title = new QLabel(windowTitle(), this);
    title->setObjectName(QStringLiteral("title"));
    auto *subtitle = new QLabel(QStringLiteral("Аутентификация пользователей"), this);
    subtitle->setObjectName(QStringLiteral("subtitle"));

    auto *labels = new QVBoxLayout;
    labels->setSpacing(4);
    labels->addWidget(title);
    labels->addWidget(subtitle);

    auto *layout = new QHBoxLayout(this);
    layout->setAlignment(Qt::AlignCenter);
    layout->setSpacing(18);
    layout->addWidget(badge);
    layout->addLayout(labels);

    QFile style(QStringLiteral(":/styles/main.qss"));
    if (style.open(QIODevice::ReadOnly)) {
        setStyleSheet(QString::fromUtf8(style.readAll()));
    } else {
        qWarning() << "Не удалось открыть встроенный файл стилей.";
    }
}
